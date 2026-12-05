"""Supervision of scan workers: spawn, attach, snapshot, command, stop.

One worker process per run. The gateway never imports the scan engine; it speaks
protocol v3 over loopback, so a gateway restart cannot kill a running scan and a
crashed scan cannot take the console down with it.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from metis.interface.web.protocol import CommandError, ProtocolClient, ProtocolError
from metis.interface.web.run_store import RunStore
from metis.interface.web.worker import READY_ENV, TOKEN_ENV


if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

_ACTIVE = frozenset({"starting", "running"})
_TERMINAL = frozenset({"completed", "failed", "stopped"})
# Agent states the worker can still be running in; a terminal run cannot leave
# any of these behind, so they are projected onto the run's own ending.
_LIVE_AGENTS = frozenset({"starting", "running", "waiting", "budget_paused"})
_READY_POLL = 0.1
_STOP_GRACE = 8.0


class RunError(RuntimeError):
    """A run could not be created, found, or commanded."""


class CapacityError(RunError):
    """The instance is already running the maximum number of scans."""


@dataclass
class Run:
    """Mutable record for one scan; the worker's stream fills in the rest."""

    id: str
    target: str
    instruction: str
    mode: str
    budget: float | None
    created_at: str
    workdir: Path
    status: str = "starting"
    error: str | None = None
    process: subprocess.Popen[bytes] | None = None
    client: ProtocolClient | None = None
    changed: threading.Event = field(default_factory=threading.Event)
    log_path: Path | None = None
    extra_env: dict[str, str] = field(default_factory=dict)
    created_by: str | None = None
    # Multi-target scans pass every in-scope target; ``target`` stays the short
    # label the dashboard and header show.
    targets: list[str] = field(default_factory=list)
    duration: str | None = None
    # Last values the worker reported, kept so a rehydrated run still shows
    # what it did and what it cost.
    scan_state: str | None = None
    usage: dict[str, Any] = field(default_factory=dict)


def _split_worker_command(raw: str) -> list[str]:
    """Parse the override, keeping Windows backslashes intact.

    POSIX shlex treats ``\\`` as an escape, which would mangle ``E:\\Metis\\...``.
    On Windows we split without expansion and then unwrap one layer of quotes,
    so a path containing spaces still arrives as a single token.
    """
    tokens = shlex.split(raw, posix=os.name != "nt")
    if os.name == "nt":
        tokens = [
            token[1:-1] if len(token) >= 2 and token[0] == token[-1] == '"' else token
            for token in tokens
        ]
    return tokens


def _default_worker_command() -> list[str]:
    """The real worker entry point, overridable for tests and custom deploys.

    ``--web-worker`` is what makes metis serve protocol v3 on a socket instead of
    running the headless CLI. Without it the gateway spawns an ordinary scan that
    never writes a ready file, and every run stalls until the ready timeout.

    ``METIS_WEB_WORKER_COMMAND`` replaces the whole command line; the gateway's
    per-run flags are appended to it. The e2e gate points it at a stub worker so
    a suite that starts a dozen runs does not spawn a dozen full interpreters.
    """
    override = os.environ.get("METIS_WEB_WORKER_COMMAND", "").strip()
    if override:
        return _split_worker_command(override)
    if getattr(sys, "frozen", False):
        return [sys.executable, "--web-worker"]
    return [
        sys.executable,
        "-c",
        "from metis.interface.main import main; main()",
        "--web-worker",
    ]


class RunManager:
    """Owns every worker process and the protocol client attached to it."""

    def __init__(
        self,
        *,
        data_dir: Path,
        max_concurrent: int = 4,
        worker_command: Sequence[str] | None = None,
        ready_timeout: float = 180.0,
    ) -> None:
        self._data_dir = data_dir
        self._max_concurrent = max_concurrent
        self._worker_command = list(worker_command or _default_worker_command())
        self._ready_timeout = ready_timeout
        self._runs: dict[str, Run] = {}
        self._lock = threading.Lock()
        self._store = RunStore(data_dir)
        self._restore()

    # -- durability ------------------------------------------------------

    def _restore(self) -> None:
        """Rebuild the run list from storage, then adopt unrecorded directories.

        Nothing is running in a fresh process, so a row that still claims to be
        active belongs to an interrupted scan and must say so rather than sit in
        the dashboard as if it were live forever.
        """
        for row in self._store.load():
            run = Run(
                id=str(row["id"]),
                target=str(row["target"]),
                instruction=str(row["instruction"] or ""),
                mode=str(row["mode"] or "deep"),
                budget=row["budget"],
                created_at=str(row["created_at"]),
                workdir=self._data_dir / "runs" / str(row["id"]),
                status=str(row["status"]),
                error=row["error"],
                created_by=row["created_by"],
                scan_state=row["scan_state"],
                usage=_as_usage(row["usage"]),
            )
            if run.status in _ACTIVE:
                run.status = "failed"
                run.error = "interrupted: the console restarted while this run was in progress"
                self._store.update(run)
            elif run.target in {"", f"run {run.id}"}:
                # Adopted before its engine record existed (or with the old
                # placeholder): re-read it, and say "unknown" if it never came.
                record = _engine_record(run.workdir)
                run.target = record["target"] if record else "unknown target"
                self._store.update(run)
            self._runs[run.id] = run
        self._adopt_orphans()

    def _adopt_orphans(self) -> None:
        """Import run directories that predate the run table (schema v6)."""
        runs_dir = self._data_dir / "runs"
        if not runs_dir.is_dir():
            return
        for workdir in sorted(runs_dir.iterdir()):
            if not workdir.is_dir() or workdir.name in self._runs:
                continue
            record = _engine_record(workdir)
            if record is None:
                continue
            run = Run(
                id=workdir.name,
                target=record["target"],
                instruction=record["instruction"],
                mode=record["mode"],
                budget=None,
                created_at=record["created_at"],
                workdir=workdir,
                status=record["status"],
                error=record["error"],
                usage=record["usage"],
            )
            self._runs[run.id] = run
            self._store.insert(run)

    @staticmethod
    def _remember_state(run: Run) -> None:
        """Copy the last reported usage and scan state onto the record."""
        client = run.client
        if client is None:
            return
        with contextlib.suppress(ProtocolError):
            state = client.snapshot().state
            run.scan_state = str(state.get("scan_state") or run.scan_state or "") or None
            usage = state.get("usage")
            if isinstance(usage, dict) and usage:
                run.usage = dict(usage)

    # -- queries ---------------------------------------------------------

    def get(self, run_id: str) -> Run:
        with self._lock:
            run = self._runs.get(run_id)
        if run is None:
            raise RunError(f"unknown run: {run_id}")
        return run

    def summaries(self) -> list[dict[str, Any]]:
        with self._lock:
            runs = list(self._runs.values())
        return [self._summary(run) for run in sorted(runs, key=lambda item: item.created_at)]

    def summary(self, run_id: str) -> dict[str, Any]:
        return self._summary(self.get(run_id))

    def snapshot(self, run_id: str) -> dict[str, Any]:
        run = self.get(run_id)
        record = self._summary(run)
        client = run.client
        if client is None:
            record.update({"state": {}, "agents": [], "vulnerabilities": [], "cursor": 0})
            return record
        snapshot = client.snapshot()
        record.update(
            {
                "state": snapshot.state,
                "revision": snapshot.revision,
                "agents": snapshot.agents,
                "vulnerabilities": snapshot.vulnerabilities,
                "cursor": snapshot.event_cursor,
            }
        )
        # The summary already carries the effective status.
        # Stopping the run kills the worker, so its last agent roster is a photo
        # taken before the stop: agents still claim to be running. The run's own
        # ending governs them — a stopped run has no live agents.
        if record["status"] in {"stopped", "failed"}:
            record["agents"] = [
                {**agent, "status": "stopped"}
                if str(agent.get("status", "")) in _LIVE_AGENTS
                else agent
                for agent in record.get("agents", [])
            ]
        return record

    def event_history(
        self, run_id: str, before: int, *, limit: int = 200, agent: str | None = None
    ) -> dict[str, Any]:
        """Back-pagination for the transcript: older events, plus the run total.

        The SSE stream seeds only the last 200 changes, so a reader that wants
        the start of a deep run asks for the window before its oldest event.
        ``agent`` narrows the page to one agent's transcript.
        """
        run = self.get(run_id)
        client = run.client
        if client is None:
            return {"events": [], "before": 0, "total": 0}
        events, next_before, total = client.event_history(before, limit=limit, agent=agent)
        return {"events": events, "before": next_before, "total": total}

    def findings(self, run_id: str) -> list[dict[str, Any]]:
        """Findings for one run, from the live client or the run directory.

        A finished worker no longer has a client attached, and the console can be
        restarted at any time, so ``vulnerabilities.json`` is the durable copy.
        """
        run = self.get(run_id)
        client = run.client
        if client is not None:
            live = client.snapshot().vulnerabilities
            if live:
                return list(live)
        # The engine writes reports into its own run directory (metis_runs/<name>/)
        # because the worker's cwd is the run workdir. Older layouts wrote it at
        # the root, so both are accepted and the newest wins.
        candidates = [run.workdir / "vulnerabilities.json"]
        candidates.extend(run.workdir.glob("metis_runs/*/vulnerabilities.json"))
        existing = [path for path in candidates if path.is_file()]
        if not existing:
            return []
        path = max(existing, key=lambda item: item.stat().st_mtime)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        if not isinstance(payload, list):
            return []
        return [item for item in payload if isinstance(item, dict)]

    # -- lifecycle -------------------------------------------------------

    def create(
        self,
        *,
        target: str,
        instruction: str = "",
        mode: str = "deep",
        budget: float | None = None,
        extra_env: dict[str, str] | None = None,
        created_by: str | None = None,
        targets: Sequence[str] | None = None,
        duration: str | None = None,
        console_origin: str | None = None,
    ) -> Run:
        cleaned = target.strip()
        if not cleaned:
            raise ValueError("target must not be empty")
        if budget is not None and budget <= 0:
            raise ValueError("budget must be greater than zero")
        with self._lock:
            if (
                sum(1 for run in self._runs.values() if run.status in _ACTIVE)
                >= self._max_concurrent
            ):
                raise CapacityError(
                    f"this instance already runs {self._max_concurrent} scans; "
                    "wait for one to finish"
                )
            run_id = uuid.uuid4().hex[:12]
            workdir = self._data_dir / "runs" / run_id
            workdir.mkdir(parents=True, exist_ok=True, mode=0o700)
            run_env = dict(extra_env or {})
            # The worker builds the noVNC hand-off text from this origin: a
            # hosted console proxies the desktop through the run page's
            # authenticated Browser panel, so the prompt must not point the
            # operator at a loopback URL only the server itself can open.
            if console_origin:
                run_env.setdefault("METIS_CONSOLE_ORIGIN", console_origin)
            run = Run(
                id=run_id,
                target=cleaned,
                instruction=instruction.strip(),
                mode=mode,
                budget=budget,
                created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                workdir=workdir,
                extra_env=run_env,
                created_by=created_by,
                targets=[item.strip() for item in (targets or []) if item.strip()] or [cleaned],
                duration=duration,
            )
            run.log_path = workdir / "worker.log"
            self._runs[run.id] = run
        self._store.insert(run)
        token = secrets.token_hex(32)
        thread = threading.Thread(
            target=self._attach,
            args=(run, token),
            name=f"run-{run.id}",
            daemon=True,
        )
        thread.start()
        return run

    def _argv(self, run: Run) -> list[str]:
        argv = [*self._worker_command, "--scan-mode", run.mode]
        for item in run.targets or [run.target]:
            argv.extend(["--target", item])
        if run.instruction:
            argv.extend(["--instruction", run.instruction])
        if run.budget is not None:
            argv.extend(["--max-budget", str(run.budget)])
        if run.duration:
            argv.extend(["--duration", run.duration])
        return argv

    def _attach(self, run: Run, token: str) -> None:
        ready_path = run.workdir / ".worker-ready.json"
        env = os.environ.copy()
        env.update(run.extra_env)
        env[TOKEN_ENV] = token
        env[READY_ENV] = str(ready_path)
        env.setdefault("METIS_TELEMETRY", "0")
        log_handle = (run.log_path or (run.workdir / "worker.log")).open("ab")
        try:
            run.process = subprocess.Popen(  # noqa: S603 - argv is built here, never a shell
                self._argv(run),
                cwd=str(run.workdir),
                env=env,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
            )
            # A stop that lands between create() and this line would otherwise
            # leave an orphan worker writing into a directory we are deleting.
            if run.status == "stopped":
                _terminate(run.process)
                return
            port = self._wait_ready(run, ready_path)
            connection = socket.create_connection(("127.0.0.1", port), timeout=15.0)
            connection.sendall(token.encode("ascii"))
            client = ProtocolClient(connection, on_change=run.changed)
            client.start()
            run.client = client
            run.status = "running"
            self._store.update(run)
            run.changed.set()
            return_code = run.process.wait()
            if run.status not in _TERMINAL:
                run.status = "completed" if return_code == 0 else "failed"
                if return_code != 0:
                    run.error = f"worker exited with status {return_code}"
        except (OSError, ProtocolError, RunError) as exc:
            run.status = "failed"
            run.error = str(exc)
            _terminate(run.process)
        finally:
            self._remember_state(run)
            self._store.update(run)
            run.changed.set()
            log_handle.close()

    def _wait_ready(self, run: Run, ready_path: Path) -> int:
        deadline = time.monotonic() + self._ready_timeout
        while time.monotonic() < deadline:
            if run.status == "stopped":
                raise RunError("run was stopped before its worker became ready")
            process = run.process
            if process is not None and process.poll() is not None:
                raise RunError(
                    f"worker exited before it was ready ({process.returncode}); see {run.log_path}"
                )
            if ready_path.is_file():
                try:
                    payload = json.loads(ready_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    time.sleep(_READY_POLL)
                    continue
                port = payload.get("port")
                if isinstance(port, int) and port > 0:
                    return port
            time.sleep(_READY_POLL)
        raise RunError(f"worker did not become ready within {self._ready_timeout:.0f}s")

    # -- control ---------------------------------------------------------

    def command(
        self, run_id: str, message_type: str, payload: dict[str, Any] | None
    ) -> dict[str, Any]:
        run = self.get(run_id)
        client = run.client
        if client is None or client.closed:
            raise RunError("run is not attached")
        try:
            return client.command(message_type, payload or {})
        except (CommandError, ProtocolError) as exc:
            raise RunError(str(exc)) from exc

    def purge_finished_before(self, cutoff: float) -> list[str]:
        """Delete terminal runs created before ``cutoff`` (epoch seconds).

        Active runs are never touched: retention is about finished work, not
        about interrupting a scan somebody is watching.
        """
        with self._lock:
            candidates = list(self._runs.values())
        removed: list[str] = []
        for run in candidates:
            if run.status not in _TERMINAL:
                continue
            try:
                created = time.mktime(time.strptime(run.created_at, "%Y-%m-%dT%H:%M:%SZ"))
            except ValueError:
                continue
            if created >= cutoff:
                continue
            try:
                self.remove(run.id)
            except RunError:
                continue
            removed.append(run.id)
        return removed

    def remove(self, run_id: str) -> None:
        """Stop the worker, forget the run, and delete its directory.

        This is the hard delete the operator asked for: afterwards nothing of the
        run survives on this instance. Deletion is verified — a worker still
        holding its log open on Windows must fail loudly, not look successful.
        """
        run = self.get(run_id)
        if run.status in _ACTIVE:
            self.stop(run_id)
        if not self._remove_tree(run.workdir):
            raise RunError(
                "run stopped, but its directory is still locked by the worker; retry in a moment"
            )
        with self._lock:
            self._runs.pop(run.id, None)
        self._store.delete(run.id)

    @staticmethod
    def _remove_tree(path: Path, attempts: int = 6) -> bool:
        last: OSError | None = None
        for attempt in range(attempts):
            try:
                shutil.rmtree(path)
            except FileNotFoundError:
                return True
            except OSError as exc:
                last = exc
                time.sleep(0.15 * (attempt + 1))
            else:
                return True
        if path.exists():
            raise RunError(f"could not delete {path}: {last}")
        return True

    def stop(self, run_id: str) -> None:
        run = self.get(run_id)
        if run.status in _TERMINAL:
            return
        run.status = "stopped"
        client = run.client
        if client is not None and not client.closed:
            with contextlib.suppress(CommandError, ProtocolError):
                client.command("app.quit", {}, timeout=3.0)
            client.close()
        process = run.process
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=_STOP_GRACE)
            except subprocess.TimeoutExpired:
                process.kill()
        self._remember_state(run)
        self._store.update(run)
        run.changed.set()

    def shutdown(self) -> None:
        """Stop every worker; used when the gateway exits."""
        with self._lock:
            run_ids = list(self._runs)
        for run_id in run_ids:
            try:
                self.stop(run_id)
            except RunError:
                continue

    # -- internals -------------------------------------------------------

    @staticmethod
    def _summary(run: Run) -> dict[str, Any]:
        state = run.client.snapshot().state if run.client is not None else {}
        usage = state.get("usage") or run.usage or {}
        scan_state = state.get("scan_state") or run.scan_state
        # The worker reports the scan's real ending while the run record may
        # still say "running". Every surface has to use the same effective
        # status, or the list says running while the run page says stopped.
        status = run.status
        if status == "running" and scan_state in _TERMINAL:
            status = str(scan_state)
        # A parked scan is not a finished one. While the worker is attached and
        # its process is alive, the root agent is sitting in its parking loop and
        # a message wakes it again, so the console must keep offering the input
        # instead of declaring the run over. Only a completed scan — or one whose
        # worker is gone — is beyond resuming.
        attached = run.client is not None and not run.client.closed
        process_alive = run.process is not None and run.process.poll() is None
        resumable = bool(attached and process_alive and scan_state != "completed")
        return {
            "id": run.id,
            "target": run.target,
            "instruction": run.instruction,
            "mode": run.mode,
            "budget": run.budget,
            "status": status,
            "error": run.error,
            "created_at": run.created_at,
            "scan_state": scan_state,
            "usage": usage,
            "duration": run.duration,
            "targets": list(run.targets),
            "resumable": resumable,
        }


def _terminate(process: subprocess.Popen[bytes] | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        process.kill()


def _as_usage(raw: object) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if not isinstance(raw, str) or not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        return {}
    return dict(parsed) if isinstance(parsed, dict) else {}


def _parse_time(value: object) -> str | None:
    """Normalise the engine's ISO timestamp to the console's format."""
    if not isinstance(value, str) or not value:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dir_time(workdir: Path) -> str:
    try:
        stamp = workdir.stat().st_mtime
    except OSError:
        stamp = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stamp))


def _engine_record(workdir: Path) -> dict[str, Any] | None:
    """Describe a run directory the console itself never recorded.

    Run directories written before schema v6 have no console row; their own
    ``run.json`` still names the target, mode, start time and outcome, so the
    dashboard can show them instead of pretending they never happened.
    """
    payload: dict[str, Any] = {}
    candidates = sorted(
        workdir.glob("metis_runs/*/run.json"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    for path in candidates:
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(loaded, dict):
            payload = loaded
            break
    if not payload and not (workdir / "worker.log").is_file():
        return None
    target = ""
    for entry in payload.get("targets_info") or []:
        if not isinstance(entry, dict):
            continue
        details = entry.get("details")
        target = str(
            entry.get("original")
            or (details.get("target_url") if isinstance(details, dict) else "")
            or ""
        )
        if target:
            break
    status = str(payload.get("status") or "")
    if status in _TERMINAL:
        error = None
    else:
        # The engine's own record says the scan never finished; the console
        # cannot know more than that, and must not claim it did.
        status = "failed"
        error = "imported from disk: this run has no recorded outcome"
    usage = payload.get("llm_usage")
    cost = usage.get("cost") if isinstance(usage, dict) else None
    return {
        "target": target or "unknown target",
        "instruction": str(payload.get("instruction") or ""),
        "mode": str(payload.get("scan_mode") or "deep"),
        "created_at": _parse_time(payload.get("start_time")) or _dir_time(workdir),
        "status": status,
        "error": error,
        "usage": {"cost": cost} if isinstance(cost, (int, float)) else {},
    }


__all__ = ["CapacityError", "Run", "RunError", "RunManager"]
