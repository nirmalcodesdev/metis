"""The decision-table slice must be pageable, not a hard 8-row wall.

44 of 49 tables hold more rows than one slice serves; the 16-row ladders are the
worst case, because the rungs an agent needs after eight failures were exactly the
ones it could never see. These tests walk a real ladder and pin the contract:
pages do not overlap, together they cover the table, and the payload says in words
when more remain.
"""

from __future__ import annotations

import asyncio
import json
import types

import pytest

from metis.agents.prompt import render_system_prompt
from metis.skills.recipes.runtime import (
    clear_recipes,
    get_recipe_playbook,
    recipe_playbook,
    record_observation,
)
from metis.skills.recipes.tables import (
    DEFAULT_SLICE,
    MAX_TABLE_ROWS,
    load_table,
    referenced_tables,
    table_slice_for,
)


# a real 16-row ladder, served by sql_injection/ladder and friends
BIG_TABLE = "payloads/sqli_ladders"


def _ctx() -> types.SimpleNamespace:
    return types.SimpleNamespace(
        tool_name="get_recipe_playbook", run_config=None, context={}, tool_call_id="t"
    )


async def _call(args: dict) -> dict:
    raw = await get_recipe_playbook.on_invoke_tool(_ctx(), json.dumps(args))
    text = raw if isinstance(raw, str) else json.dumps(raw)
    return json.loads(text)


def test_the_fixture_table_is_actually_bigger_than_one_slice() -> None:
    table = load_table(BIG_TABLE)
    assert table is not None
    assert len(table.rows) > DEFAULT_SLICE


def test_default_slice_reports_that_more_remain() -> None:
    payload = table_slice_for(BIG_TABLE)
    assert payload["rows_served"] == DEFAULT_SLICE
    assert payload["has_more"] is True
    assert payload["next_offset"] == DEFAULT_SLICE
    assert "row_offset=8" in payload["paging_hint"]


def test_pages_do_not_overlap_and_together_cover_the_table() -> None:
    total = len(load_table(BIG_TABLE).rows)
    seen: list[str] = []
    offset = 0
    pages = 0
    while True:
        payload = table_slice_for(BIG_TABLE, offset=offset)
        seen.extend(row["id"] for row in payload["rows"])
        pages += 1
        if not payload["has_more"]:
            break
        offset = payload["next_offset"]
        assert pages < 10, "paging did not terminate"

    assert len(seen) == len(set(seen)), "a row was served twice"
    assert len(seen) == total, "paging did not cover the table"


def test_offset_past_the_end_is_explicit_not_silent() -> None:
    payload = table_slice_for(BIG_TABLE, offset=10_000)
    assert payload["rows_served"] == 0
    assert payload["has_more"] is False
    assert payload["rows_total"] > 0
    assert "past the last" in payload["paging_hint"]


def test_limit_is_honoured_and_can_serve_the_whole_table() -> None:
    total = len(load_table(BIG_TABLE).rows)
    payload = table_slice_for(BIG_TABLE, limit=MAX_TABLE_ROWS)
    assert payload["rows_served"] == total
    assert payload["has_more"] is False


def test_negative_offset_is_clamped() -> None:
    payload = table_slice_for(BIG_TABLE, offset=-5)
    assert payload["offset"] == 0
    assert payload["rows_served"] == DEFAULT_SLICE


def _at_fingerprint() -> None:
    """Clear state and advance sql_injection to the stage that serves a 16-row table."""
    clear_recipes()
    record_observation(
        "sql_injection",
        "surface",
        {"sinks": {"count": 2}, "situation": {"matched": 1}},
        surface="https://t/x?id=1",
    )


def test_recipe_playbook_passes_paging_through() -> None:
    _at_fingerprint()
    # sql_injection/fingerprint serves fingerprints/sqli_dialects (16 rows)
    pb = recipe_playbook("sql_injection", table_limit=3, table_offset=2)
    table = pb["current_stage"].get("table") or {}
    assert table.get("rows_total", 0) > DEFAULT_SLICE
    assert table.get("rows_served") == 3
    assert table.get("offset") == 2
    assert table.get("has_more") is True


def test_recipe_playbook_default_is_unchanged() -> None:
    _at_fingerprint()
    pb = recipe_playbook("sql_injection")
    table = pb["current_stage"].get("table") or {}
    assert table.get("rows_served") == DEFAULT_SLICE
    assert table.get("offset") == 0


def test_tool_exposes_paging_to_the_agent() -> None:
    _at_fingerprint()
    pb = asyncio.run(_call({"class_name": "sql_injection", "row_offset": 8}))
    table = pb["current_stage"]["table"]
    assert table["offset"] == 8
    assert table["rows_served"] > 0


def test_tool_clamps_an_absurd_max_rows() -> None:
    _at_fingerprint()
    pb = asyncio.run(_call({"class_name": "sql_injection", "max_rows": 10_000}))
    table = pb["current_stage"]["table"]
    assert table["rows_served"] <= MAX_TABLE_ROWS


def test_tool_default_keeps_context_small() -> None:
    _at_fingerprint()
    pb = asyncio.run(_call({"class_name": "sql_injection"}))
    assert pb["current_stage"]["table"]["rows_served"] == DEFAULT_SLICE


@pytest.mark.parametrize("is_root", [True, False])
def test_prompt_tells_the_agent_to_page(is_root: bool) -> None:
    prompt = render_system_prompt(
        scan_mode="deep", is_root=is_root, skills=[] if is_root else ["xss"], interactive=False
    )
    assert "has_more: true" in prompt
    assert "row_offset=<next_offset>" in prompt


def test_every_truncated_stage_is_paginable() -> None:
    """No table may exceed the cap without a next_offset: that is the whole fix."""
    truncated = 0
    for ref in referenced_tables():
        payload = table_slice_for(ref)
        if payload.get("available") and payload["rows_total"] > DEFAULT_SLICE:
            truncated += 1
            assert payload["has_more"] is True
            assert payload["next_offset"] == DEFAULT_SLICE
    assert truncated > 0, "expected tables larger than one slice"
