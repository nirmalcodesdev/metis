"""A bootstrap that dies mid-setup must not leave its transport behind.

The bootstrap now runs concurrently with the scan start, so teardown can
cancel it at any await — including inside ``Client.connect()``, where the
client exists but no caller will ever see it to close it.
"""

from __future__ import annotations

import asyncio
import sys
import types
from types import SimpleNamespace
from typing import Any

import pytest

from metis.runtime.caido_bootstrap import bootstrap_caido, reconnect_caido


class _FakeExecResult:
    stderr = b""
    exit_code = 0

    def __init__(self, stdout: str) -> None:
        self.stdout = stdout

    def ok(self) -> bool:
        return True


class _FakeSession:
    async def exec(self, *_args: Any, **_kwargs: Any) -> _FakeExecResult:
        return _FakeExecResult('{"data":{"loginAsGuest":{"token":{"accessToken":"t"}}}}')


class _FakeClient:
    def __init__(self, connect_error: BaseException) -> None:
        self.connect_error = connect_error
        self.closed = False

    async def connect(self) -> None:
        raise self.connect_error

    async def aclose(self) -> None:
        self.closed = True


async def _bootstrap_expecting(
    monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> _FakeClient:
    """Run a bootstrap whose ``connect()`` fails with ``error``."""
    client = _FakeClient(error)
    # The SDK is imported inside bootstrap_caido (it is slow to import), so the
    # fakes are injected as the modules it imports.
    sdk = types.ModuleType("caido_sdk_client")
    sdk.Client = lambda *_a, **_k: client  # type: ignore[attr-defined]
    sdk.TokenAuthOptions = lambda token: token  # type: ignore[attr-defined]
    sdk_types = types.ModuleType("caido_sdk_client.types")
    sdk_types.CreateProjectOptions = lambda **_k: None  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "caido_sdk_client", sdk)
    monkeypatch.setitem(sys.modules, "caido_sdk_client.types", sdk_types)

    with pytest.raises(type(error)):
        await bootstrap_caido(
            _FakeSession(),  # type: ignore[arg-type]
            host_url="http://host",
            container_url="http://container",
        )
    return client


async def test_cancellation_during_connect_closes_the_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = await _bootstrap_expecting(monkeypatch, asyncio.CancelledError())
    assert client.closed


async def test_failed_connect_closes_the_client(monkeypatch: pytest.MonkeyPatch) -> None:
    client = await _bootstrap_expecting(monkeypatch, RuntimeError("no listener"))
    assert client.closed


# ---------------------------------------------------------------------------
# Success path and reconnect project re-selection
# ---------------------------------------------------------------------------


class _FakeProject:
    def __init__(self, project_id: str, name: str) -> None:
        self.id = project_id
        self.name = name


class _FakeProjectAPI:
    def __init__(
        self,
        projects: list[_FakeProject],
        create_result: _FakeProject,
    ) -> None:
        self.projects = projects
        self.create_result = create_result
        self.selected: list[str] = []
        self.create_calls: list[dict[str, Any]] = []

    async def list(self) -> list[_FakeProject]:
        return self.projects

    async def create(self, options: Any) -> _FakeProject:
        self.create_calls.append({"name": options.name, "temporary": options.temporary})
        return self.create_result

    async def select(self, project_id: Any) -> _FakeProject:
        self.selected.append(str(project_id))
        return self.create_result


class _FakeProjectClient:
    def __init__(self, project_api: _FakeProjectAPI) -> None:
        self.project = project_api
        self.closed = False

    async def connect(self) -> None:
        return None

    async def aclose(self) -> None:
        self.closed = True


def _install_project_sdk(monkeypatch: pytest.MonkeyPatch, client: _FakeProjectClient) -> None:
    """Inject fake ``caido_sdk_client`` modules (the real SDK is slow to import)."""
    sdk = types.ModuleType("caido_sdk_client")
    sdk.Client = lambda *_a, **_k: client  # type: ignore[attr-defined]
    sdk.TokenAuthOptions = lambda token: token  # type: ignore[attr-defined]
    sdk_types = types.ModuleType("caido_sdk_client.types")

    def _create_options(**kw: Any) -> SimpleNamespace:
        return SimpleNamespace(**kw)

    sdk_types.CreateProjectOptions = _create_options  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "caido_sdk_client", sdk)
    monkeypatch.setitem(sys.modules, "caido_sdk_client.types", sdk_types)


async def test_bootstrap_returns_project_id_and_persistent_project(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project_api = _FakeProjectAPI([], _FakeProject("p-1", "sandbox"))
    client = _FakeProjectClient(project_api)
    _install_project_sdk(monkeypatch, client)

    resolved, project_id = await bootstrap_caido(
        _FakeSession(),  # type: ignore[arg-type]
        host_url="http://host",
        container_url="http://container",
    )
    assert resolved is client
    assert project_id == "p-1"
    # Non-temporary: captured traffic must survive a supervisor-driven restart.
    assert project_api.create_calls == [{"name": "sandbox", "temporary": False}]
    assert project_api.selected == ["p-1"]


async def test_reconnect_reselects_the_same_project(monkeypatch: pytest.MonkeyPatch) -> None:
    project_api = _FakeProjectAPI([], _FakeProject("p-1", "sandbox"))
    client = _FakeProjectClient(project_api)
    _install_project_sdk(monkeypatch, client)

    resolved, project_id = await reconnect_caido(
        _FakeSession(),  # type: ignore[arg-type]
        host_url="http://host",
        container_url="http://container",
        project_id="p-1",
    )
    assert resolved is client
    assert project_id == "p-1"
    assert project_api.selected == ["p-1"]
    assert project_api.create_calls == []


async def test_reconnect_falls_back_to_sandbox_project_by_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project_api = _FakeProjectAPI(
        [_FakeProject("p-9", "other"), _FakeProject("p-2", "sandbox")],
        _FakeProject("p-new", "sandbox"),
    )
    client = _FakeProjectClient(project_api)
    _install_project_sdk(monkeypatch, client)

    original_select = project_api.select

    async def _select(project_id: Any) -> _FakeProject:
        if str(project_id) == "gone":
            raise RuntimeError("UnknownIdUserError: gone")
        return await original_select(project_id)

    project_api.select = _select  # type: ignore[method-assign]

    _resolved, project_id = await reconnect_caido(
        _FakeSession(),  # type: ignore[arg-type]
        host_url="http://host",
        container_url="http://container",
        project_id="gone",
    )
    assert project_id == "p-2"
    assert project_api.selected == ["p-2"]
    assert project_api.create_calls == []


async def test_reconnect_creates_a_project_when_none_survive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project_api = _FakeProjectAPI([], _FakeProject("p-new", "sandbox"))
    client = _FakeProjectClient(project_api)
    _install_project_sdk(monkeypatch, client)

    original_select = project_api.select

    async def _select(project_id: Any) -> _FakeProject:
        if str(project_id) == "gone":
            raise RuntimeError("UnknownIdUserError: gone")
        return await original_select(project_id)

    project_api.select = _select  # type: ignore[method-assign]

    _resolved, project_id = await reconnect_caido(
        _FakeSession(),  # type: ignore[arg-type]
        host_url="http://host",
        container_url="http://container",
        project_id="gone",
    )
    assert project_id == "p-new"
    assert project_api.create_calls == [{"name": "sandbox", "temporary": False}]


async def test_reconnect_failure_closes_the_client(monkeypatch: pytest.MonkeyPatch) -> None:
    project_api = _FakeProjectAPI([], _FakeProject("p-1", "sandbox"))
    client = _FakeProjectClient(project_api)
    _install_project_sdk(monkeypatch, client)

    async def _select(_project_id: Any) -> _FakeProject:
        raise RuntimeError("project state invalid")

    project_api.select = _select  # type: ignore[method-assign]

    with pytest.raises(RuntimeError, match="project state invalid"):
        await reconnect_caido(
            _FakeSession(),  # type: ignore[arg-type]
            host_url="http://host",
            container_url="http://container",
            project_id="p-1",
        )
    assert client.closed is True
