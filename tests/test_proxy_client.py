"""Tests for the shared Caido client lifecycle and proxy call serialization.

Covers the caching + serialization guarantees of ``caido_api.call_with_client``
(the sandbox-imported path) and ``proxy.tools._call`` (the host-side path). The
Caido GraphQL transport is not concurrency-safe, so both paths must run one
call at a time against the shared client.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents.tool_context import ToolContext
from caido_sdk_client.errors import OperationUserError

from metis.runtime.caido_handle import CaidoBootstrapHandle, SharedCaidoClient
from metis.tools.proxy import caido_api, tools
from metis.tools.proxy_manager.engine import get_proxy_manager


if TYPE_CHECKING:
    from collections.abc import Iterator


class _FakeClient:
    def __init__(self, name: str) -> None:
        self.name = name
        self.closed = False
        self.graphql: Any = None

    async def aclose(self) -> None:
        self.closed = True


@pytest.fixture(autouse=True)
def _clear_cache() -> Iterator[None]:
    caido_api._CLIENT_CACHE.clear()
    yield
    caido_api._CLIENT_CACHE.clear()


async def test_call_with_client_reuses_cached_client(monkeypatch: pytest.MonkeyPatch) -> None:
    cached = _FakeClient("cached")
    caido_api._CLIENT_CACHE["default"] = cast("Any", cached)

    async def _new() -> Any:
        raise AssertionError("_new_client must not run when a client is cached")

    monkeypatch.setattr(caido_api, "_new_client", _new)

    seen: dict[str, Any] = {}

    async def fn(client: Any) -> str:
        seen["client"] = client
        return "ok"

    assert await caido_api.call_with_client(fn) == "ok"
    assert seen["client"] is cached


async def test_call_with_client_creates_and_caches_when_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = _FakeClient("fresh")

    async def _new() -> Any:
        return created

    monkeypatch.setattr(caido_api, "_new_client", _new)

    seen: dict[str, Any] = {}

    async def fn(client: Any) -> str:
        seen["client"] = client
        return "ok"

    assert await caido_api.call_with_client(fn) == "ok"
    assert seen["client"] is created
    assert caido_api._CLIENT_CACHE["default"] is created


async def test_failed_init_does_not_poison_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _new() -> Any:
        raise ConnectionRefusedError("caido not up yet")

    monkeypatch.setattr(caido_api, "_new_client", _new)

    async def fn(_client: Any) -> str:
        return "unreachable"

    with pytest.raises(ConnectionRefusedError):
        await caido_api.call_with_client(fn)
    assert "default" not in caido_api._CLIENT_CACHE


async def test_call_with_client_propagates_errors() -> None:
    cached = _FakeClient("cached")
    caido_api._CLIENT_CACHE["default"] = cast("Any", cached)

    async def fn(_client: Any) -> str:
        raise ValueError("Invalid HTTPQL filter")

    with pytest.raises(ValueError, match="Invalid HTTPQL"):
        await caido_api.call_with_client(fn)
    assert caido_api._CLIENT_CACHE["default"] is cached


async def test_call_with_client_serializes_concurrent_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    caido_api._CLIENT_CACHE["default"] = cast("Any", _FakeClient("shared"))

    async def _new() -> Any:
        raise AssertionError("no new client expected")

    monkeypatch.setattr(caido_api, "_new_client", _new)

    state = {"active": 0, "max": 0}

    async def fn(_client: Any) -> str:
        state["active"] += 1
        state["max"] = max(state["max"], state["active"])
        await asyncio.sleep(0.01)
        state["active"] -= 1
        return "ok"

    await asyncio.gather(*(caido_api.call_with_client(fn) for _ in range(6)))
    assert state["max"] == 1


async def test_host_call_serializes_concurrent_calls() -> None:
    shared = SharedCaidoClient(cast("Any", _FakeClient("host")))
    state = {"active": 0, "max": 0}

    async def fn(_client: Any) -> str:
        state["active"] += 1
        state["max"] = max(state["max"], state["active"])
        await asyncio.sleep(0.01)
        state["active"] -= 1
        return "ok"

    await asyncio.gather(*(tools._call(shared, fn) for _ in range(6)))
    assert state["max"] == 1


def _headers_named(raw: bytes, name: str) -> list[str]:
    head = raw.decode("utf-8").split("\r\n\r\n", 1)[0]
    return [
        line.split(":", 1)[1].strip()
        for line in head.split("\r\n")[1:]
        if line.split(":", 1)[0].strip().lower() == name.lower()
    ]


def test_build_raw_request_recomputes_content_length_for_modified_body() -> None:
    # The captured request declared Content-Length: 12 (original body); the
    # replayed body is longer. The emitted request must carry exactly one
    # Content-Length equal to the ACTUAL body length, or the target truncates
    # the modified payload (or the connection desyncs).
    body = '{"user":"a\' OR 1=1 -- injected long payload"}'
    _conn, raw = caido_api.build_raw_request(
        method="POST",
        url="https://example.com/login",
        headers={"content-length": "12", "Content-Type": "application/json"},
        body=body,
    )
    sent_body = raw.decode("utf-8").split("\r\n\r\n", 1)[1]
    assert sent_body == body
    assert _headers_named(raw, "Content-Length") == [str(len(body.encode("utf-8")))]


def test_build_raw_request_drops_transfer_encoding_for_modified_body() -> None:
    body = '{"user":"updated"}'
    _conn, raw = caido_api.build_raw_request(
        method="POST",
        url="https://example.com/login",
        headers={
            "tRaNsFeR-EnCoDiNg": "chunked",
            "Content-Length": "7",
            "Content-Type": "application/json",
        },
        body=body,
    )
    assert _headers_named(raw, "Transfer-Encoding") == []
    assert _headers_named(raw, "Content-Length") == [str(len(body.encode("utf-8")))]


def test_build_raw_request_drops_stale_content_length_for_empty_body() -> None:
    # A body cleared to empty must not keep the inherited (non-zero) length.
    _conn, raw = caido_api.build_raw_request(
        method="POST",
        url="https://example.com/x",
        headers={"Content-Length": "12"},
        body="",
    )
    assert _headers_named(raw, "Content-Length") == []


class _Ctx:
    def __init__(self, context: Any) -> None:
        self.context = context


async def test_ctx_caido_wraps_a_raw_client() -> None:
    client = _FakeClient("host")
    got = await tools._ctx_caido(cast("Any", _Ctx({"caido_client": client})))
    assert isinstance(got, SharedCaidoClient)
    assert got.peek_client() is client


async def test_ctx_caido_passes_through_the_shared_holder() -> None:
    shared = SharedCaidoClient(_FakeClient("host"))
    got = await tools._ctx_caido(cast("Any", _Ctx({"caido_client": shared})))
    assert got is shared


async def test_ctx_caido_returns_none_without_client() -> None:
    assert await tools._ctx_caido(cast("Any", _Ctx({}))) is None
    assert await tools._ctx_caido(cast("Any", _Ctx(None))) is None


async def test_ctx_caido_resolves_bootstrap_handle() -> None:
    shared = SharedCaidoClient(_FakeClient("host"))

    async def _bootstrap() -> Any:
        return shared

    handle = CaidoBootstrapHandle(asyncio.ensure_future(_bootstrap()))
    got = await tools._ctx_caido(cast("Any", _Ctx({"caido_client": handle})))
    assert got is shared


async def test_ctx_caido_degrades_when_bootstrap_failed() -> None:
    async def _bootstrap() -> Any:
        raise RuntimeError("caido never came up")

    handle = CaidoBootstrapHandle(asyncio.ensure_future(_bootstrap()))
    assert await tools._ctx_caido(cast("Any", _Ctx({"caido_client": handle}))) is None


class _FakeGraphQL:
    def __init__(self, answers: dict[str, list[Any]]) -> None:
        self.answers = answers
        self.queries: list[tuple[str, dict[str, Any]]] = []

    async def query(self, document: str, variables: dict[str, Any]) -> dict[str, Any]:
        self.queries.append((document, dict(variables)))
        answer = self.answers[variables["id"]].pop(0)
        if isinstance(answer, Exception):
            raise answer
        return {"request": answer}


async def test_existing_request_ids_select_only_the_id() -> None:
    client = _FakeClient("host")
    graphql = _FakeGraphQL({"1042": [{"id": "1042"}], "1088": [None]})
    client.graphql = graphql

    existing = await tools.existing_request_ids(
        cast("Any", _Ctx({"caido_client": client})),
        ["1042", "1088"],
    )

    assert existing == {"1042"}
    assert [variables["id"] for _, variables in graphql.queries] == ["1042", "1088"]
    for document, _ in graphql.queries:
        assert "raw" not in document
        assert "{ id }" in document


async def test_existing_request_ids_retry_once_before_giving_up() -> None:
    client = _FakeClient("host")
    graphql = _FakeGraphQL(
        {
            "1042": [TimeoutError("deadline exceeded"), {"id": "1042"}],
            "1088": [TimeoutError("deadline exceeded"), TimeoutError("deadline exceeded")],
        }
    )
    client.graphql = graphql

    with pytest.raises(TimeoutError):
        await tools.existing_request_ids(
            cast("Any", _Ctx({"caido_client": client})),
            ["1042", "1088"],
        )

    assert [variables["id"] for _, variables in graphql.queries] == [
        "1042",
        "1042",
        "1088",
        "1088",
    ]


def test_err_logs_caido_errors_as_warnings(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("WARNING", logger="metis.tools.proxy.tools"):
        tools._err("list_requests", OperationUserError(""))

    [record] = caplog.records
    assert record.levelname == "WARNING"


# ---------------------------------------------------------------------------
# Transport-death classification and sandbox-path reconnect
# ---------------------------------------------------------------------------


def test_is_restartable_transport_error_matches_name_and_text() -> None:
    class NetworkUserError(Exception):
        pass

    assert caido_api.is_restartable_transport_error(NetworkUserError("boom")) is True
    assert caido_api.is_restartable_transport_error(RuntimeError("Connector is closed")) is True
    assert caido_api.is_restartable_transport_error(RuntimeError("Server disconnected")) is True
    assert (
        caido_api.is_restartable_transport_error(RuntimeError("Transport is already connected"))
        is True
    )
    assert caido_api.is_restartable_transport_error(ValueError("Invalid HTTPQL filter")) is False
    assert caido_api.is_restartable_transport_error(TimeoutError("deadline")) is False


def test_is_restartable_transport_error_walks_the_cause_chain() -> None:
    # __cause__ chaining (raise ... from ...) is matched.
    inner = ConnectionRefusedError(111, "Connection refused")
    outer = RuntimeError("request failed")
    outer.__cause__ = inner
    assert caido_api.is_restartable_transport_error(outer) is True

    # __context__ chaining (raise inside except) is matched too.
    context_error = ConnectionResetError("Connection reset by peer")
    chained = RuntimeError("request failed")
    chained.__context__ = context_error
    assert caido_api.is_restartable_transport_error(chained) is True


async def test_call_with_client_rebuilds_and_retries_reads_after_transport_death(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dead = _FakeClient("dead")
    fresh = _FakeClient("fresh")
    caido_api._CLIENT_CACHE["default"] = cast("Any", dead)

    async def _new() -> Any:
        return fresh

    monkeypatch.setattr(caido_api, "_new_client", _new)

    calls: list[int] = []

    async def fn(_client: Any) -> str:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("Server disconnected")
        return "ok"

    assert await caido_api.call_with_client(fn) == "ok"
    assert len(calls) == 2
    assert caido_api._CLIENT_CACHE["default"] is fresh
    assert dead.closed is True


async def test_call_with_client_heals_but_reraises_mutations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dead = _FakeClient("dead")
    fresh = _FakeClient("fresh")
    caido_api._CLIENT_CACHE["default"] = cast("Any", dead)

    async def _new() -> Any:
        return fresh

    monkeypatch.setattr(caido_api, "_new_client", _new)

    calls: list[int] = []

    async def fn(_client: Any) -> str:
        calls.append(1)
        raise RuntimeError("connection refused")

    with pytest.raises(RuntimeError, match="connection refused"):
        await caido_api.call_with_client(fn, idempotent=False)
    assert len(calls) == 1
    assert "default" not in caido_api._CLIENT_CACHE
    assert dead.closed is True


async def test_call_with_client_keeps_client_on_non_transport_error() -> None:
    cached = _FakeClient("cached")
    caido_api._CLIENT_CACHE["default"] = cast("Any", cached)

    async def fn(_client: Any) -> str:
        raise ValueError("Invalid HTTPQL filter")

    with pytest.raises(ValueError, match="Invalid HTTPQL"):
        await caido_api.call_with_client(fn)
    assert caido_api._CLIENT_CACHE["default"] is cached


# ---------------------------------------------------------------------------
# Proxy-health advisory injection
# ---------------------------------------------------------------------------


def _unstable_ctx() -> Any:
    shared = SharedCaidoClient(_FakeClient("host"), "p1")
    shared._reconnect_times.extend([time.monotonic(), time.monotonic()])
    return _Ctx({"caido_client": shared})


async def test_proxy_health_hint_reads_the_shared_holder() -> None:
    hint = tools._proxy_health_hint(cast("Any", _unstable_ctx()))
    assert hint is not None
    assert hint["status"] == "unstable"


async def test_proxy_health_hint_none_when_healthy_or_raw_client() -> None:
    healthy = SharedCaidoClient(_FakeClient("host"), "p1")
    assert tools._proxy_health_hint(cast("Any", _Ctx({"caido_client": healthy}))) is None
    assert tools._proxy_health_hint(cast("Any", _Ctx({"caido_client": _FakeClient("h")}))) is None
    assert tools._proxy_health_hint(cast("Any", _Ctx({}))) is None
    assert tools._proxy_health_hint(None) is None


async def test_proxy_health_advisory_appends_field_when_unstable() -> None:
    @tools._proxy_health_advisory
    async def fake_tool(_ctx: Any) -> str:
        return json.dumps({"success": True, "entries": [1, 2]})

    raw = await fake_tool(_unstable_ctx())
    payload = json.loads(raw)
    assert payload["success"] is True
    assert payload["entries"] == [1, 2]
    assert payload["proxy_health"]["status"] == "unstable"


async def test_proxy_health_advisory_leaves_healthy_payloads_untouched() -> None:
    healthy = SharedCaidoClient(_FakeClient("host"), "p1")

    @tools._proxy_health_advisory
    async def fake_tool(_ctx: Any) -> str:
        return json.dumps({"success": True})

    raw = await fake_tool(cast("Any", _Ctx({"caido_client": healthy})))
    assert json.loads(raw) == {"success": True}


async def test_proxy_health_advisory_survives_non_json_result() -> None:
    @tools._proxy_health_advisory
    async def fake_tool(_ctx: Any) -> str:
        return "plain text"

    raw = await fake_tool(_unstable_ctx())
    assert raw == "plain text"


async def test_repair_proxy_project_reselects_and_purges_upstream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shared = SharedCaidoClient(_FakeClient("host"), "p1")

    async def fake_repair(force_reconnect: bool = False) -> str:
        assert force_reconnect is True
        return "p1"

    monkeypatch.setattr(shared, "repair_project", fake_repair)

    monkeypatch.setattr(
        caido_api,
        "sync_caido_upstream_proxy",
        lambda *_args, **_kwargs: {"synced": True, "active": False},
    )

    mgr = get_proxy_manager()
    monkeypatch.setattr(
        mgr, "test_connection", lambda: {"success": False, "error": "407 Auth failed"}
    )
    mgr.enabled = True

    tctx: ToolContext[Any] = ToolContext(
        context={"caido_client": shared},
        tool_name="repair_proxy_project",
        tool_call_id="call-repair-1",
        tool_arguments="{}",
    )
    res_raw = await tools.repair_proxy_project.on_invoke_tool(tctx, "{}")
    res = json.loads(res_raw)
    assert res["success"] is True
    assert res["project_id"] == "p1"
    assert res["outcome"] == "reselected"
    assert res["upstream_purged"] is True
    assert mgr.enabled is False


async def test_repair_proxy_project_fails_without_client() -> None:
    tctx: ToolContext[Any] = ToolContext(
        context={},
        tool_name="repair_proxy_project",
        tool_call_id="call-repair-2",
        tool_arguments="{}",
    )
    res_raw = await tools.repair_proxy_project.on_invoke_tool(tctx, "{}")
    res = json.loads(res_raw)
    assert res["success"] is False
    assert "not available" in res["error"]

