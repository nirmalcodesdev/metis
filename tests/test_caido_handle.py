"""Tests for the concurrent Caido bootstrap handle and the shared client holder."""

from __future__ import annotations

import asyncio
import time
from typing import TYPE_CHECKING, Any

import pytest

from metis.runtime.caido_handle import (
    CaidoBootstrapHandle,
    SharedCaidoClient,
    is_project_loss_error,
)


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable


class _FakeClient:
    def __init__(self) -> None:
        self.closed = False

    async def aclose(self) -> None:
        self.closed = True


def _handle(coro: Any) -> CaidoBootstrapHandle:
    return CaidoBootstrapHandle(asyncio.ensure_future(coro))


async def test_get_waits_for_the_bootstrap() -> None:
    client = _FakeClient()
    started = asyncio.Event()

    async def _bootstrap() -> Any:
        started.set()
        await asyncio.sleep(0.01)
        return client

    handle = _handle(_bootstrap())
    await started.wait()
    assert handle.peek() is None
    assert await handle.get() is client
    assert handle.peek() is client


async def test_get_reraises_bootstrap_failure_to_every_caller() -> None:
    async def _bootstrap() -> Any:
        raise RuntimeError("caido never came up")

    handle = _handle(_bootstrap())
    for _ in range(2):
        with pytest.raises(RuntimeError, match="caido never came up"):
            await handle.get()
    assert handle.peek() is None


async def test_caller_cancellation_does_not_cancel_the_shared_bootstrap() -> None:
    client = _FakeClient()

    async def _bootstrap() -> Any:
        await asyncio.sleep(0.05)
        return client

    handle = _handle(_bootstrap())

    with pytest.raises(TimeoutError):
        await asyncio.wait_for(handle.get(), timeout=0.01)

    assert await handle.get() is client


async def test_aclose_closes_a_finished_client() -> None:
    client = _FakeClient()

    async def _bootstrap() -> Any:
        return client

    handle = _handle(_bootstrap())
    await handle.get()
    await handle.aclose()
    assert client.closed is True


async def test_aclose_cancels_an_in_flight_bootstrap() -> None:
    cancelled = asyncio.Event()

    async def _bootstrap() -> Any:
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            cancelled.set()
            raise
        return _FakeClient()

    handle = _handle(_bootstrap())
    await asyncio.sleep(0)
    await handle.aclose()
    assert cancelled.is_set()


async def test_aclose_swallows_a_failed_bootstrap() -> None:
    async def _bootstrap() -> Any:
        raise RuntimeError("boom")

    handle = _handle(_bootstrap())
    with pytest.raises(RuntimeError, match="boom"):
        await handle.get()
    await handle.aclose()


# ---------------------------------------------------------------------------
# SharedCaidoClient: serialization + transport-death reconnect
# ---------------------------------------------------------------------------


class _SharedFakeClient:
    def __init__(self, name: str) -> None:
        self.name = name
        self.closed = False

    async def aclose(self) -> None:
        self.closed = True


def _shared(
    client: _SharedFakeClient,
    reconnect: Callable[[str | None], Awaitable[tuple[Any, str | None]]] | None = None,
    project_id: str | None = "p1",
) -> SharedCaidoClient:
    return SharedCaidoClient(client, project_id, reconnect=reconnect)


async def test_shared_call_passes_the_live_client() -> None:
    client = _SharedFakeClient("a")
    seen: dict[str, Any] = {}

    async def fn(c: Any) -> str:
        seen["c"] = c
        return "ok"

    assert await _shared(client).call(fn) == "ok"
    assert seen["c"] is client


async def test_shared_call_serializes_concurrent_calls() -> None:
    shared = _shared(_SharedFakeClient("a"))
    state = {"active": 0, "max": 0}

    async def fn(_c: Any) -> str:
        state["active"] += 1
        state["max"] = max(state["max"], state["active"])
        await asyncio.sleep(0.01)
        state["active"] -= 1
        return "ok"

    await asyncio.gather(*(shared.call(fn) for _ in range(6)))
    assert state["max"] == 1


async def test_shared_call_reconnects_and_retries_reads_once() -> None:
    dead = _SharedFakeClient("dead")
    fresh = _SharedFakeClient("fresh")
    reconnects: list[str | None] = []
    calls: list[str] = []

    async def _reconnect(project_id: str | None) -> tuple[Any, str | None]:
        reconnects.append(project_id)
        return fresh, "p2"

    async def fn(c: Any) -> str:
        calls.append(c.name)
        if c.name == "dead":
            raise RuntimeError("Server disconnected")
        return "ok"

    shared = _shared(dead, reconnect=_reconnect)
    assert await shared.call(fn) == "ok"
    assert calls == ["dead", "fresh"]
    assert reconnects == ["p1"]
    assert shared.project_id == "p2"
    assert shared.reconnect_count == 1
    assert dead.closed is True


async def test_shared_call_heals_but_reraises_mutations() -> None:
    dead = _SharedFakeClient("dead")
    fresh = _SharedFakeClient("fresh")
    calls: list[str] = []

    async def _reconnect(_project_id: str | None) -> tuple[Any, str | None]:
        return fresh, "p2"

    async def fn(_c: Any) -> str:
        calls.append("x")
        raise RuntimeError("connection refused")

    shared = _shared(dead, reconnect=_reconnect)
    with pytest.raises(RuntimeError, match="connection refused"):
        await shared.call(fn, idempotent=False)
    assert calls == ["x"]
    assert shared.peek_client() is fresh
    assert shared.project_id == "p2"
    assert dead.closed is True


async def test_shared_call_does_not_retry_a_failing_retry() -> None:
    first = _SharedFakeClient("a")
    second = _SharedFakeClient("b")
    calls: list[str] = []

    async def _reconnect(_project_id: str | None) -> tuple[Any, str | None]:
        return second, "p2"

    async def fn(c: Any) -> str:
        calls.append(c.name)
        raise RuntimeError("Server disconnected")

    shared = _shared(first, reconnect=_reconnect)
    with pytest.raises(RuntimeError, match="Server disconnected"):
        await shared.call(fn)
    assert calls == ["a", "b"]


async def test_shared_call_reraises_non_transport_errors() -> None:
    reconnects: list[str | None] = []

    async def _reconnect(project_id: str | None) -> tuple[Any, str | None]:
        reconnects.append(project_id)
        return _SharedFakeClient("fresh"), None

    async def fn(_c: Any) -> str:
        raise ValueError("Invalid HTTPQL filter")

    shared = _shared(_SharedFakeClient("a"), reconnect=_reconnect)
    with pytest.raises(ValueError, match="Invalid HTTPQL"):
        await shared.call(fn)
    assert reconnects == []
    assert shared.reconnect_count == 0


async def test_shared_call_without_reconnect_raises_through() -> None:
    async def fn(_c: Any) -> str:
        raise RuntimeError("Server disconnected")

    shared = _shared(_SharedFakeClient("a"), reconnect=None)
    with pytest.raises(RuntimeError, match="Server disconnected"):
        await shared.call(fn)


async def test_shared_call_surfaces_reconnect_failure() -> None:
    async def _reconnect(_project_id: str | None) -> tuple[Any, str | None]:
        raise RuntimeError("caido still down")

    async def fn(_c: Any) -> str:
        raise RuntimeError("Server disconnected")

    shared = _shared(_SharedFakeClient("dead"), reconnect=_reconnect)
    with pytest.raises(RuntimeError, match="reconnect failed"):
        await shared.call(fn)
    assert shared.reconnect_count == 0


async def test_shared_aclose_then_call_raises() -> None:
    client = _SharedFakeClient("a")
    shared = _shared(client)
    await shared.aclose()
    assert client.closed is True

    async def fn(_c: Any) -> str:
        return "ok"

    with pytest.raises(RuntimeError, match="closed"):
        await shared.call(fn)


async def test_shared_health_hint_healthy_by_default() -> None:
    shared = _shared(_SharedFakeClient("a"))
    assert shared.health_hint() is None


async def test_shared_health_hint_degraded_after_one_recent_reconnect() -> None:
    dead = _SharedFakeClient("dead")
    fresh = _SharedFakeClient("fresh")

    async def _reconnect(_project_id: str | None) -> tuple[Any, str | None]:
        return fresh, "p2"

    async def fn(c: Any) -> str:
        if c.name == "dead":
            raise RuntimeError("Server disconnected")
        return "ok"

    shared = _shared(dead, reconnect=_reconnect)
    await shared.call(fn)

    hint = shared.health_hint()
    assert hint is not None
    assert hint["status"] == "degraded"
    assert hint["reconnects_recent"] == 1
    assert hint["reconnects_total"] == 1
    assert "restarted recently" in hint["advisory"]


async def test_shared_health_hint_unstable_after_two_recent_reconnects() -> None:
    shared = _shared(_SharedFakeClient("a"))
    shared._reconnect_times.extend([time.monotonic(), time.monotonic()])

    hint = shared.health_hint()
    assert hint is not None
    assert hint["status"] == "unstable"
    assert hint["reconnects_recent"] == 2
    assert "Do NOT launch new bulk sweeps" in hint["advisory"]


async def test_shared_health_hint_ignores_reconnects_outside_the_window() -> None:
    shared = _shared(_SharedFakeClient("a"))
    # Old enough to be outside the 600s window: settled history, not instability.
    shared._reconnect_times.append(time.monotonic() - 900)

    assert shared.health_hint() is None


class _ProjectLossClient:
    """Fake SDK client whose project surface raises/behaves as configured."""

    def __init__(
        self,
        *,
        existing: list[tuple[str, str]] | None = None,
        select_error: Exception | None = None,
        fail_first_call_with: Exception | None = None,
    ) -> None:
        self.name = "project-loss"
        self.closed = False
        self.created: list[str] = []
        self.selected: list[str] = []
        self._existing = list(existing or [])
        self._select_error = select_error
        self._fail = fail_first_call_with
        self.project = _FakeProjectSurface(self)

    async def aclose(self) -> None:
        self.closed = True


class _FakeProject:
    def __init__(self, project_id: str, name: str) -> None:
        self.id = project_id
        self.name = name


class _CreatedProject:
    def __init__(self, project_id: str, name: str) -> None:
        self.id = project_id
        self.name = name


class _FakeProjectSurface:
    def __init__(self, owner: _ProjectLossClient) -> None:
        self._owner = owner

    async def select(self, project_id: str) -> None:
        if self._owner._select_error is not None:
            raise self._owner._select_error
        # A project that is not in the catalog cannot be selected — this is the
        # state loss the repair path is meant to handle.
        known = {pid for pid, _ in self._owner._existing}
        if project_id not in known:
            raise RuntimeError(f"project not found: {project_id}")
        self._owner.selected.append(project_id)

    async def list(self) -> list[_FakeProject]:
        return [_FakeProject(pid, name) for pid, name in self._owner._existing]

    async def create(self, options: Any) -> _CreatedProject:
        name = getattr(options, "name", "sandbox")
        project_id = f"new-{len(self._owner.created) + 1}"
        self._owner.created.append(project_id)
        self._owner._existing.append((project_id, name))
        return _CreatedProject(project_id, name)


def test_is_project_loss_error_classifies_state_loss_not_transport() -> None:
    assert is_project_loss_error(RuntimeError("No project selected"))
    assert is_project_loss_error(RuntimeError("GraphQL error: database error: unable to open"))
    # A transport death is the other path's job, not this one.
    assert not is_project_loss_error(RuntimeError("connection refused"))
    # Chain walking still finds the root cause.
    wrapped = RuntimeError("query failed")
    wrapped.__cause__ = ValueError("project not found")
    assert is_project_loss_error(wrapped)


async def test_shared_call_repairs_project_and_retries_on_state_loss() -> None:
    client = _ProjectLossClient(existing=[("p1", "sandbox")])
    shared = _shared(client)
    calls: list[int] = []

    async def fn(_c: Any) -> str:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("No project selected")
        return "recovered"

    assert await shared.call(fn) == "recovered"
    assert calls == [1, 1]
    assert client.selected == ["p1"]
    assert shared.project_id == "p1"


async def test_shared_call_recreates_project_when_by_name_and_id_are_gone() -> None:
    client = _ProjectLossClient(existing=[])
    shared = _shared(client, project_id="gone-project")

    async def fn(_c: Any) -> str:
        if not client.selected:
            raise RuntimeError("database error: no such table: requests")
        return "ok"

    assert await shared.call(fn) == "ok"
    assert client.created == ["new-1"]
    assert shared.project_id == "new-1"


async def test_repair_project_returns_none_when_client_surface_is_unusable() -> None:
    """A client with no project surface at all cannot be repaired."""
    client = _SharedFakeClient("no-project-surface")
    shared = _shared(client)

    assert await shared.repair_project() is None


async def test_repair_project_reselects_without_recreating() -> None:
    client = _ProjectLossClient(existing=[("p9", "sandbox")])
    shared = _shared(client)

    assert await shared.repair_project() == "p9"
    assert client.created == []
    assert client.selected == ["p9"]


async def test_transport_failure_still_uses_reconnect_not_project_repair() -> None:
    client = _SharedFakeClient("a")
    reconnects: list[str | None] = []

    async def reconnect(project_id: str | None) -> tuple[Any, str | None]:
        reconnects.append(project_id)
        return _SharedFakeClient("b"), "p2"

    shared = _shared(client, reconnect=reconnect)
    state = {"fail": True}

    async def fn(_c: Any) -> str:
        if state["fail"]:
            state["fail"] = False
            raise RuntimeError("Server disconnected")
        return "ok"

    assert await shared.call(fn) == "ok"
    assert reconnects == ["p1"]
    assert shared.project_id == "p2"


async def test_repair_project_force_reconnect_rebuilds_client() -> None:
    client = _SharedFakeClient("broken")
    reconnected: list[str | None] = []

    async def reconnect(project_id: str | None) -> tuple[Any, str | None]:
        reconnected.append(project_id)
        return _SharedFakeClient("fresh"), "p-fresh"

    shared = _shared(client, reconnect=reconnect, project_id="p-old")
    res = await shared.repair_project(force_reconnect=True)
    assert res == "p-fresh"
    assert reconnected == ["p-old"]
    assert shared.project_id == "p-fresh"
    assert client.closed is True

