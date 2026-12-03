"""Worker supervision: spawn, attach, snapshot, command, stop, and capacity."""

from __future__ import annotations

import json
import sys
import time
from typing import TYPE_CHECKING

import pytest


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from pathlib import Path

from metis.interface.web.run_store import RunStore
from metis.interface.web.runs import CapacityError, Run, RunManager, _default_worker_command
from metis.interface.web.server import _compose_instruction


FAKE_WORKER = r"""
import json
import os
import socket
import struct
import sys
import time

token = os.environ["METIS_WEB_WORKER_TOKEN"].encode()
ready_path = os.environ["METIS_WORKER_READY_FILE"]

listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 0))
listener.listen(1)
with open(ready_path, "w", encoding="utf-8") as handle:
    json.dump({"port": listener.getsockname()[1]}, handle)

connection, _ = listener.accept()

def read_exactly(size):
    chunks = []
    remaining = size
    while remaining:
        chunk = connection.recv(remaining)
        if not chunk:
            raise SystemExit(1)
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)

assert read_exactly(len(token)) == token

def send(message):
    raw = json.dumps(message).encode()
    connection.sendall(struct.pack(">I", len(raw)) + raw)

def receive():
    size = struct.unpack(">I", read_exactly(4))[0]
    return json.loads(read_exactly(size))

CAPS = ["state-revisions", "collection-deltas", "structured-command-errors", "agents-collection"]
send({"version": 3, "type": "hello", "payload": {"capabilities": CAPS}})
receive()
send({"version": 3, "type": "state",
      "payload": {"revision": 1, "state": {"scan_state": "running", "usage": {"cost": 0.5}}}})
send({"version": 3, "type": "collection_bootstrap",
      "payload": {"collection": "agents", "revision": 1, "cursor": 0, "next_cursor": 1,
                  "done": True, "items": [{"id": "root", "name": "Metis", "status": "running"}]}})

while True:
    message = receive()
    if message["type"] == "app.quit":
        send({"version": 3, "type": "command_result", "request_id": message["request_id"],
              "payload": {"ok": True, "command": "app.quit", "result": {"quitting": True}}})
        break
    send({"version": 3, "type": "command_result", "request_id": message["request_id"],
          "payload": {"ok": True, "command": message["type"], "result": {"sent": True}}})
time.sleep(0.1)
"""


def _wait_for(predicate: Callable[[], bool], *, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("condition not reached in time")


@pytest.fixture
def manager(tmp_path: Path) -> Iterator[RunManager]:
    instance = RunManager(
        data_dir=tmp_path,
        max_concurrent=2,
        worker_command=[sys.executable, "-c", FAKE_WORKER],
    )
    try:
        yield instance
    finally:
        instance.shutdown()


def test_create_attaches_and_snapshots(manager: RunManager) -> None:
    run = manager.create(target="https://example.test", mode="quick", budget=5.0)
    _wait_for(lambda: manager.summary(run.id)["status"] == "running")
    snapshot = manager.snapshot(run.id)
    assert snapshot["state"]["scan_state"] == "running"
    assert [agent["id"] for agent in snapshot["agents"]] == ["root"]
    assert snapshot["usage"]["cost"] == 0.5


def test_command_round_trip(manager: RunManager) -> None:
    run = manager.create(target="https://example.test", mode="quick")
    _wait_for(lambda: manager.summary(run.id)["status"] == "running")
    result = manager.command(run.id, "agent.stop", {"agent_id": "root"})
    assert result == {"sent": True}


def test_event_history_stays_empty_without_events(manager: RunManager) -> None:
    """Back-pagination answers honestly when the run has no events yet."""
    run = manager.create(target="https://example.test", mode="quick")
    _wait_for(lambda: manager.summary(run.id)["status"] == "running")
    assert manager.event_history(run.id, 1) == {"events": [], "before": 0, "total": 0}


def test_capacity_is_enforced(tmp_path: Path) -> None:
    instance = RunManager(
        data_dir=tmp_path,
        max_concurrent=1,
        worker_command=[sys.executable, "-c", FAKE_WORKER],
    )
    try:
        first = instance.create(target="https://example.test", mode="quick")
        _wait_for(lambda: instance.summary(first.id)["status"] == "running")
        with pytest.raises(CapacityError):
            instance.create(target="https://second.test", mode="quick")
    finally:
        instance.shutdown()


def test_stop_ends_the_run(manager: RunManager) -> None:
    run = manager.create(target="https://example.test", mode="quick")
    _wait_for(lambda: manager.summary(run.id)["status"] == "running")
    manager.stop(run.id)
    assert manager.summary(run.id)["status"] == "stopped"


def test_unknown_run_raises(manager: RunManager) -> None:
    with pytest.raises(Exception, match="unknown run"):
        manager.get("missing")


def test_worker_that_never_gets_ready_fails(tmp_path: Path) -> None:
    instance = RunManager(
        data_dir=tmp_path,
        max_concurrent=1,
        worker_command=[sys.executable, "-c", "raise SystemExit(3)"],
        ready_timeout=5.0,
    )
    try:
        run = instance.create(target="https://example.test", mode="quick")
        _wait_for(lambda: instance.summary(run.id)["status"] == "failed")
        assert "worker exited" in (instance.summary(run.id)["error"] or "")
    finally:
        instance.shutdown()


def test_default_worker_command_asks_for_the_worker_protocol() -> None:
    """The gateway must spawn a worker, not a plain headless scan.

    Without --web-worker the child runs the CLI scan, never announces a ready
    file, and every run stalls until the ready timeout — which is exactly what
    happened before this test existed.
    """
    command = _default_worker_command()
    assert "--web-worker" in command


def test_worker_argv_includes_the_flag_on_every_run(tmp_path: Path) -> None:
    manager = RunManager(
        data_dir=tmp_path,
        worker_command=[sys.executable, "-c", FAKE_WORKER, "--web-worker"],
    )
    try:
        run = manager.create(target="https://flag.test", mode="quick")
        argv = manager._argv(run)
        assert "--web-worker" in argv
        assert argv[-2:] != ["--scan-mode", "quick"] or "--target" in argv
    finally:
        manager.shutdown()


def test_findings_are_read_from_the_engine_run_directory(tmp_path: Path) -> None:
    """The engine writes metis_runs/<scan>/vulnerabilities.json, not the workdir root."""
    manager = RunManager(
        data_dir=tmp_path,
        worker_command=[sys.executable, "-c", "import time; time.sleep(5)"],
        ready_timeout=5.0,
    )
    try:
        run = manager.create(target="https://nested.test", mode="quick")
        scan_dir = run.workdir / "metis_runs" / "nested-test_ab12"
        scan_dir.mkdir(parents=True, exist_ok=True)
        (scan_dir / "vulnerabilities.json").write_text(
            json.dumps([{"id": "VULN-9", "title": "Nested finding", "severity": "high"}]),
            encoding="utf-8",
        )
        findings = manager.findings(run.id)
        assert [item["id"] for item in findings] == ["VULN-9"]
    finally:
        manager.shutdown()


def test_runs_survive_a_manager_restart(tmp_path: Path) -> None:
    """A new gateway must list the runs the previous one supervised.

    History used to live only in memory, so restarting the console hid every
    previous scan from the dashboard even though its directory and findings were
    still on disk.
    """
    first = RunManager(
        data_dir=tmp_path,
        max_concurrent=2,
        worker_command=[sys.executable, "-c", FAKE_WORKER],
    )
    try:
        run = first.create(target="https://survives.test", mode="quick", created_by=None)
        _wait_for(lambda: first.summary(run.id)["status"] == "running")
        assert first.summary(run.id)["usage"]["cost"] == 0.5
    finally:
        first.shutdown()

    second = RunManager(data_dir=tmp_path, max_concurrent=2)
    try:
        summary = second.summary(run.id)
        assert summary["target"] == "https://survives.test"
        assert summary["status"] == "stopped"
        # The last reported cost is part of the record, not of the connection.
        assert summary["usage"]["cost"] == 0.5
    finally:
        second.shutdown()


def test_a_row_that_claims_to_be_running_is_marked_interrupted(tmp_path: Path) -> None:
    """A hard restart leaves "running" rows behind; they must not look live."""
    workdir = tmp_path / "runs" / "crashed12345"
    workdir.mkdir(parents=True)
    RunStore(tmp_path).insert(
        Run(
            id="crashed12345",
            target="https://crashed.test",
            instruction="",
            mode="deep",
            budget=None,
            created_at="2026-11-29T00:00:00Z",
            workdir=workdir,
            status="running",
        )
    )

    manager = RunManager(data_dir=tmp_path, max_concurrent=2)
    try:
        summary = manager.summary("crashed12345")
        assert summary["status"] == "failed"
        assert "interrupted" in str(summary["error"])
    finally:
        manager.shutdown()


def test_duration_and_targets_reach_the_worker_argv(tmp_path: Path) -> None:
    """A scoped scan passes every target and its time window to the engine."""
    manager = RunManager(
        data_dir=tmp_path,
        max_concurrent=1,
        worker_command=[sys.executable, "-c", "import time; time.sleep(5)"],
        ready_timeout=0.2,
    )
    run = Run(
        id="argv00000001",
        target="https://a.test +1",
        instruction="Authorised scope",
        mode="deep",
        budget=None,
        created_at="2026-11-29T00:00:00Z",
        workdir=tmp_path,
        targets=["https://a.test", "https://b.test"],
        duration="2h",
    )
    argv = manager._argv(run)
    assert argv.count("--target") == 2
    assert "https://a.test" in argv and "https://b.test" in argv
    assert "--duration" in argv
    assert argv[argv.index("--duration") + 1] == "2h"
    assert argv[argv.index("--instruction") + 1] == "Authorised scope"


def test_scope_is_composed_into_the_instruction_prompt() -> None:
    """The launch fields become one prompt the agent can actually follow."""
    prompt = _compose_instruction(
        ["https://app.test", "api.test"], ["/admin"], "1h30m", "Test account demo:demo."
    )
    assert "Authorised scope" in prompt
    assert "- https://app.test" in prompt
    assert "- api.test" in prompt
    assert "Out of scope" in prompt
    assert "- /admin" in prompt
    assert "Time budget: 1h30m" in prompt
    assert "Test account demo:demo." in prompt

    bare = _compose_instruction(["https://app.test"], [], None, "")
    assert "Out of scope" not in bare
    assert "Time budget" not in bare


def test_legacy_run_directories_are_adopted(tmp_path: Path) -> None:
    """Directories from before the run table still belong on the dashboard."""
    workdir = tmp_path / "runs" / "legacy000001"
    scan_dir = workdir / "metis_runs" / "legacy-test_ab12"
    scan_dir.mkdir(parents=True)
    (scan_dir / "run.json").write_text(
        json.dumps(
            {
                "start_time": "2026-11-28T21:15:02.123456+00:00",
                "status": "completed",
                "scan_mode": "quick",
                "targets_info": [{"original": "https://legacy.test"}],
                "llm_usage": {"cost": 1.25},
            }
        ),
        encoding="utf-8",
    )

    manager = RunManager(data_dir=tmp_path, max_concurrent=2)
    try:
        summary = manager.summary("legacy000001")
        assert summary["target"] == "https://legacy.test"
        assert summary["status"] == "completed"
        assert summary["created_at"] == "2026-11-28T21:15:02Z"
        assert summary["usage"]["cost"] == 1.25
    finally:
        manager.shutdown()

    # Adopted once, then remembered: a second start must not duplicate it.
    again = RunManager(data_dir=tmp_path, max_concurrent=2)
    try:
        assert len(again.summaries()) == 1
    finally:
        again.shutdown()


def test_an_unfinished_legacy_directory_is_not_claimed_as_completed(tmp_path: Path) -> None:
    workdir = tmp_path / "runs" / "legacy000002"
    scan_dir = workdir / "metis_runs" / "legacy-test_cd34"
    scan_dir.mkdir(parents=True)
    (scan_dir / "run.json").write_text(
        json.dumps({"status": "running", "scan_mode": "deep", "targets_info": []}),
        encoding="utf-8",
    )

    manager = RunManager(data_dir=tmp_path, max_concurrent=2)
    try:
        summary = manager.summary("legacy000002")
        assert summary["status"] == "failed"
        assert "no recorded outcome" in str(summary["error"])
    finally:
        manager.shutdown()


def test_removing_a_run_forgets_its_record(tmp_path: Path) -> None:
    manager = RunManager(
        data_dir=tmp_path,
        max_concurrent=2,
        worker_command=[sys.executable, "-c", FAKE_WORKER],
    )
    try:
        run = manager.create(target="https://deleted.test", mode="quick")
        _wait_for(lambda: manager.summary(run.id)["status"] == "running")
        manager.remove(run.id)
    finally:
        manager.shutdown()

    again = RunManager(data_dir=tmp_path, max_concurrent=2)
    try:
        assert again.summaries() == []
    finally:
        again.shutdown()


def test_worker_command_honours_an_override(monkeypatch: pytest.MonkeyPatch) -> None:
    """The e2e gate and custom deploys can replace the worker command line."""
    monkeypatch.setenv(
        "METIS_WEB_WORKER_COMMAND",
        'uv run --no-sync python "C:/Program Files/metis/stub worker.py"',
    )
    # The quoted path stays one token on every platform.
    assert _default_worker_command() == [
        "uv",
        "run",
        "--no-sync",
        "python",
        "C:/Program Files/metis/stub worker.py",
    ]

    monkeypatch.delenv("METIS_WEB_WORKER_COMMAND")
    assert _default_worker_command()[-1] == "--web-worker"


STOPPED_REPORT_WORKER = r"""
import json
import os
import socket
import struct
import time

token = os.environ["METIS_WEB_WORKER_TOKEN"].encode()
ready_path = os.environ["METIS_WORKER_READY_FILE"]

listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 0))
listener.listen(1)
with open(ready_path, "w", encoding="utf-8") as handle:
    json.dump({"port": listener.getsockname()[1]}, handle)

connection, _ = listener.accept()

def read_exactly(size):
    chunks = []
    remaining = size
    while remaining:
        chunk = connection.recv(remaining)
        if not chunk:
            raise SystemExit(1)
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)

assert read_exactly(len(token)) == token

def send(message):
    raw = json.dumps(message).encode()
    connection.sendall(struct.pack(">I", len(raw)) + raw)

def receive():
    size = struct.unpack(">I", read_exactly(4))[0]
    return json.loads(read_exactly(size))

CAPS = ["state-revisions", "collection-deltas", "structured-command-errors", "agents-collection"]
send({"version": 3, "type": "hello", "payload": {"capabilities": CAPS}})
receive()
# The worker still holds the socket open, but the scan itself has ended.
send({"version": 3, "type": "state",
      "payload": {"revision": 1, "state": {"scan_state": "stopped", "usage": {"cost": 0.2}}}})
send({"version": 3, "type": "collection_bootstrap",
      "payload": {"collection": "agents", "revision": 1, "cursor": 0, "next_cursor": 1,
                  "done": True, "items": [{"id": "root", "name": "Metis", "status": "stopped"}]}})
while True:
    message = receive()
    send({"version": 3, "type": "command_result", "request_id": message["request_id"],
          "payload": {"ok": True, "command": message["type"], "result": {}}})
    if message["type"] == "app.quit":
        break
time.sleep(0.1)
"""


def test_summary_and_snapshot_report_the_same_ending(tmp_path: Path) -> None:
    """The list and the run page must never disagree about a run's status."""
    manager = RunManager(
        data_dir=tmp_path,
        max_concurrent=2,
        worker_command=[sys.executable, "-c", STOPPED_REPORT_WORKER],
    )
    try:
        run = manager.create(target="https://agree.test", mode="quick")
        _wait_for(lambda: manager.summary(run.id).get("scan_state") == "stopped")
        # The record still says running; the worker's ending wins everywhere.
        assert manager.summary(run.id)["status"] == "stopped"
        assert manager.summary(run.id)["status"] == manager.snapshot(run.id)["status"]
        assert manager.summaries()[-1]["status"] == "stopped"
    finally:
        manager.shutdown()


def test_a_stopped_run_stays_resumable_while_its_worker_lives(tmp_path: Path) -> None:
    """A parked scan is not a finished one: the console keeps offering input."""
    manager = RunManager(
        data_dir=tmp_path,
        max_concurrent=2,
        worker_command=[sys.executable, "-c", STOPPED_REPORT_WORKER],
    )
    try:
        run = manager.create(target="https://resume.test", mode="quick")
        _wait_for(lambda: manager.summary(run.id).get("scan_state") == "stopped")

        assert manager.summary(run.id)["resumable"] is True
        assert manager.snapshot(run.id)["resumable"] is True

        manager.stop(run.id)

        assert manager.summary(run.id)["resumable"] is False
    finally:
        manager.shutdown()


def test_stopping_the_run_stops_every_agent(manager: RunManager) -> None:
    """A stopped run cannot leave a live agent behind in the snapshot."""
    run = manager.create(target="https://stopme.test", mode="quick")
    _wait_for(lambda: manager.summary(run.id)["status"] == "running")
    before = manager.snapshot(run.id)
    assert [agent["status"] for agent in before["agents"]] == ["running"]

    manager.stop(run.id)

    after = manager.snapshot(run.id)
    assert after["status"] == "stopped"
    # The worker's last roster still said running; the run's ending governs it.
    assert [agent["status"] for agent in after["agents"]] == ["stopped"]
