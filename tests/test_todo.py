from __future__ import annotations

import json
from typing import Any

import pytest
from agents.tool_context import ToolContext

from metis.tools.todo import tools
from metis.tools.todo.tools import (
    _coerce_priority,
    create_todo,
    delete_todo,
    list_todos,
    mark_todo_done,
    update_todo,
)


@pytest.fixture(autouse=True)
def _isolate_store() -> Any:
    tools._todos_storage.clear()
    yield
    tools._todos_storage.clear()


async def _create(todos: list[Any], agent_id: str = "root") -> dict[str, Any]:
    ctx = ToolContext(
        context={"agent_id": agent_id},
        tool_name="create_todo",
        tool_call_id="call-1",
        tool_arguments="{}",
    )
    raw = await create_todo.on_invoke_tool(ctx, json.dumps({"todos": json.dumps(todos)}))
    return json.loads(raw)  # type: ignore[no-any-return]


def test_unknown_priority_falls_back_to_normal() -> None:
    assert _coerce_priority("medium") == "normal"
    assert _coerce_priority("urgent") == "normal"
    assert _coerce_priority("high") == "high"


@pytest.mark.asyncio
async def test_one_bad_priority_no_longer_discards_the_batch() -> None:
    result = await _create(
        [
            {"title": "Recon", "priority": "medium"},
            {"title": "Probe /admin", "priority": "sky-high"},
            {"title": "Report"},
        ]
    )

    assert result["success"] is True
    assert result["created_count"] == 3
    by_title = {c["title"]: c["priority"] for c in result["created"]}
    assert by_title["Recon"] == "normal"
    assert by_title["Probe /admin"] == "normal"
    assert by_title["Report"] == "normal"


@pytest.mark.asyncio
async def test_duplicate_titles_within_a_batch_are_skipped() -> None:
    result = await _create(
        [
            {"title": "Subdomain enumeration"},
            {"title": "Content discovery"},
            {"title": "Subdomain enumeration"},
            {"title": "content discovery"},
        ]
    )

    assert result["created_count"] == 2
    assert {c["title"] for c in result["created"]} == {
        "Subdomain enumeration",
        "Content discovery",
    }
    assert len(result["skipped"]) == 2
    assert all(s["reason"] == "duplicate title" for s in result["skipped"])


@pytest.mark.asyncio
async def test_a_title_already_on_the_list_is_not_created_again() -> None:
    await _create([{"title": "Crawl with katana"}])
    result = await _create([{"title": "crawl with katana"}, {"title": "JS analysis"}])

    assert [c["title"] for c in result["created"]] == ["JS analysis"]
    assert [s["title"] for s in result["skipped"]] == ["crawl with katana"]
    assert result["total_count"] == 2


def test_coerce_never_raises() -> None:
    assert _coerce_priority("nonsense") == "normal"
    assert _coerce_priority(None) == "normal"
    assert _coerce_priority("high") == "high"
    for value in (2, ["high"], {"p": 1}, True):
        assert _coerce_priority(value) == "normal"  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_non_string_priority_does_not_fail_the_batch() -> None:
    result = await _create(
        [
            {"title": "Recon", "priority": 2},
            {"title": "Probe", "priority": ["high"]},
            {"title": "Report"},
        ]
    )

    assert result["success"] is True
    assert result["created_count"] == 3
    assert {c["priority"] for c in result["created"]} == {"normal"}


@pytest.mark.asyncio
async def test_create_todo_direct_single_fields() -> None:
    ctx = ToolContext(
        context={"agent_id": "root"},
        tool_name="create_todo",
        tool_call_id="call-single",
        tool_arguments="{}",
    )
    raw = await create_todo.on_invoke_tool(
        ctx,
        json.dumps({
            "title": "Probe /api/v1/auth",
            "priority": "high",
            "description": "Check for JWT bypass",
        }),
    )
    res = json.loads(raw)
    assert res["success"] is True
    assert res["created_count"] == 1
    assert res["created"][0]["title"] == "Probe /api/v1/auth"
    assert res["created"][0]["priority"] == "high"


@pytest.mark.asyncio
async def test_create_todo_native_list_and_string_list() -> None:
    ctx = ToolContext(
        context={"agent_id": "root"},
        tool_name="create_todo",
        tool_call_id="call-native",
        tool_arguments="{}",
    )
    # Native list of dicts (no double JSON stringification!)
    raw1 = await create_todo.on_invoke_tool(
        ctx,
        json.dumps({
            "todos": [
                {"title": "Task One", "priority": "critical"},
                {"title": "Task Two", "priority": "low"},
            ]
        }),
    )
    res1 = json.loads(raw1)
    assert res1["success"] is True
    assert res1["created_count"] == 2

    # Native list of strings
    raw2 = await create_todo.on_invoke_tool(
        ctx,
        json.dumps({"todos": ["Task Three", "Task Four"]}),
    )
    res2 = json.loads(raw2)
    assert res2["success"] is True
    assert res2["created_count"] == 2
    assert res2["total_count"] == 4


@pytest.mark.asyncio
async def test_update_and_mark_and_delete_with_direct_id() -> None:
    ctx = ToolContext(
        context={"agent_id": "root"},
        tool_name="create_todo",
        tool_call_id="call-crud",
        tool_arguments="{}",
    )
    raw = await create_todo.on_invoke_tool(
        ctx,
        json.dumps({"title": "Initial Task", "priority": "normal"}),
    )
    res = json.loads(raw)
    todo_id = res["created"][0]["todo_id"]

    # Direct update with todo_id
    upd_raw = await update_todo.on_invoke_tool(
        ctx,
        json.dumps({"todo_id": todo_id, "priority": "high", "status": "in_progress"}),
    )
    upd_res = json.loads(upd_raw)
    assert upd_res["success"] is True
    assert todo_id in upd_res["updated"]

    # Direct mark done with todo_id
    done_raw = await mark_todo_done.on_invoke_tool(
        ctx,
        json.dumps({"todo_id": todo_id}),
    )
    done_res = json.loads(done_raw)
    assert done_res["success"] is True
    assert todo_id in done_res["marked"]

    # Verify status in list
    list_raw = await list_todos.on_invoke_tool(ctx, json.dumps({}))
    list_res = json.loads(list_raw)
    item = next(t for t in list_res["todos"] if t["todo_id"] == todo_id)
    assert item["status"] == "done"
    assert item["priority"] == "high"

    # Direct delete with todo_id
    del_raw = await delete_todo.on_invoke_tool(
        ctx,
        json.dumps({"todo_id": todo_id}),
    )
    del_res = json.loads(del_raw)
    assert del_res["success"] is True
    assert todo_id in del_res["deleted"]
    assert del_res["total_count"] == 0
