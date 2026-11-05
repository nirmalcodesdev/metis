from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest
from agents.tool import FunctionTool

from metis.agents import factory
from metis.core.stall_detector import (
    StallTracker,
    is_local_utility_or_polling_command,
    normalize_command,
    normalize_result_outcome,
)


def test_normalize_command_strips_echo_banners_and_temp_files() -> None:
    path_param = "action=query&token=abc123"
    endpoint = "https://api.example.com/service/endpoint"
    cmd15 = (
        'echo "=== attempt - 15th ==="; '
        f'curl -sk -X POST "{endpoint}" -d "id=1" '
        f'--data-urlencode "url=http://internal.service:8080/path?{path_param}" '
        '-o /tmp/m5.html -w "code=%{http_code} size=%{size_download}\\n"; cat /tmp/m5.html; echo; '
        'curl -sk "https://api.example.com/health" | grep -o "status-ok\\|status-pending"'
    )

    cmd16 = (
        'echo "=== attempt - 16th ==="; '
        f'curl -sk -X POST "{endpoint}" -d "id=1" '
        f'--data-urlencode "url=http://internal.service:8080/path?{path_param}" '
        '-o /tmp/m6.html -w "code=%{http_code} size=%{size_download}\\n"; cat /tmp/m6.html; echo; '
        'curl -sk "https://api.example.com/health" | grep -o "status-ok\\|status-pending"'
    )

    cmd17 = (
        'echo "=== attempt - 17th ==="; '
        f'curl -sk -X POST "{endpoint}" -d "id=1" '
        f'--data-urlencode "url=http://internal.service:8080/path?{path_param}" '
        '-o /tmp/m7.html -w "code=%{http_code} size=%{size_download}\\n"; cat /tmp/m7.html; echo; '
        'curl -sk "https://api.example.com/health" | grep -o "status-ok\\|status-pending"'
    )

    sig15 = normalize_command(cmd15)
    sig16 = normalize_command(cmd16)
    sig17 = normalize_command(cmd17)

    assert sig15 == sig16 == sig17
    assert "/tmp/NORM_FILE" in sig15  # noqa: S108
    assert "attempt" not in sig15


def test_normalize_result_outcome_abstracts_dynamic_numbers_and_counters() -> None:
    res1 = "code=200 size=3\n body=282"
    res2 = "code=200 size=3\n body=790"
    res3 = "code=200 size=2\n body=75"

    norm1 = normalize_result_outcome(res1)
    norm2 = normalize_result_outcome(res2)
    norm3 = normalize_result_outcome(res3)

    assert norm1 == norm2 == norm3
    assert norm1 == "code=<NUM> size=<NUM> body=<NUM>"


def test_stall_tracker_detects_repeated_commands_and_triggers_rejection() -> None:
    tracker = StallTracker()
    agent_id = "agent_tester"
    tool_name = "exec_command"

    cmd = {
        "cmd": 'curl -s "https://api.example.com/resource?id=1"'
    }

    # First attempt
    count1 = tracker.record(agent_id, tool_name, cmd, '{"status": "ok", "items": 12}')
    assert count1 == 1
    assert not tracker.should_reject(agent_id, tool_name, cmd)

    # Second attempt (counter changed from 12 to 15)
    count2 = tracker.record(agent_id, tool_name, cmd, '{"status": "ok", "items": 15}')
    assert count2 == 2
    assert not tracker.should_reject(agent_id, tool_name, cmd)

    # Third attempt: count reaches 3, next execution is rejected
    count3 = tracker.record(agent_id, tool_name, cmd, '{"status": "ok", "items": 18}')
    assert count3 == 3
    assert tracker.should_reject(agent_id, tool_name, cmd)

    msg = tracker.get_rejection_message(tool_name, cmd, count3)
    assert "TOOL_STALL_REJECTED" in msg
    assert "Duplicate execution blocked" in msg


def test_normalize_command_strips_sleep_comments_and_cosmetic_flags() -> None:
    cmd1 = 'curl -s -k "https://api.example.com/data?id=1" -o /tmp/m1.json'
    cmd2 = 'sleep 2; curl -v "https://api.example.com/data?id=1" -o /tmp/m2.json; echo ""'
    cmd3 = 'curl --silent --insecure "https://api.example.com/data?id=1" -o /tmp/m3.json # retry'
    cmd4 = "curl 'https://api.example.com/data?id=1' -o /tmp/m4.json"

    sig1 = normalize_command(cmd1)
    sig2 = normalize_command(cmd2)
    sig3 = normalize_command(cmd3)
    sig4 = normalize_command(cmd4)

    assert sig1 == sig2 == sig3 == sig4
    assert "sleep" not in sig1
    assert "retry" not in sig1
    assert "/tmp/NORM_FILE" in sig1  # noqa: S108


def test_is_local_utility_or_polling_command_exempts_inspection() -> None:
    assert is_local_utility_or_polling_command("cat /tmp/run.log")
    assert is_local_utility_or_polling_command("tail -n 20 /tmp/run.log")
    assert is_local_utility_or_polling_command("ps aux | grep ffuf")
    assert is_local_utility_or_polling_command("echo 'test'")
    assert is_local_utility_or_polling_command("sleep 2; cat /tmp/run.log")

    assert not is_local_utility_or_polling_command("curl -s http://target/api")
    assert not is_local_utility_or_polling_command("python3 /workspace/exploit.py")
    assert not is_local_utility_or_polling_command("nmap -sV target")


def test_polling_commands_not_rejected_even_after_many_repeats() -> None:
    tracker = StallTracker()
    agent_id = "agent_poll"
    tool_name = "exec_command"
    cmd = {"cmd": "cat /tmp/nmap.log"}

    for i in range(10):
        tracker.record(agent_id, tool_name, cmd, f"Scanning progress {i}%")
        assert not tracker.should_reject(agent_id, tool_name, cmd)


def test_sliding_window_detects_alternating_tool_loops() -> None:
    tracker = StallTracker()
    agent_id = "agent_loop"

    cmd_a = {"cmd": 'curl "http://target/api/user?id=1"'}
    cmd_b = {"cmd": 'curl "http://target/api/other"'}

    # Round 1: A then B
    tracker.record(agent_id, "exec_command", cmd_a, "baseline 200")
    tracker.record(agent_id, "exec_command", cmd_b, "baseline 200")
    assert not tracker.should_reject(agent_id, "exec_command", cmd_a)

    # Round 2: A then B
    tracker.record(agent_id, "exec_command", cmd_a, "baseline 200")
    tracker.record(agent_id, "exec_command", cmd_b, "baseline 200")
    assert not tracker.should_reject(agent_id, "exec_command", cmd_a)

    # Round 3: A executes 3rd time in sliding window
    tracker.record(agent_id, "exec_command", cmd_a, "baseline 200")

    # Next invocation of A must be rejected!
    assert tracker.should_reject(agent_id, "exec_command", cmd_a)


@pytest.mark.asyncio
async def test_offensive_tools_stall_guard_rejects_repeated_calls() -> None:
    seen: list[str] = []

    async def invoke(_ctx: Any, raw_input: str) -> str:
        seen.append(raw_input)
        return '{"status": 200, "body": "unmutated"}'

    tool = FunctionTool(
        name="repeat_request",
        description="Repeats request",
        params_json_schema={},
        on_invoke_tool=invoke,
    )
    guarded = factory._with_stall_guard(tool)
    ctx: Any = SimpleNamespace(context={"agent_id": "guard_agent"})
    payload = json.dumps({"request_id": "req-123", "param": "test"})

    # Attempts 1, 2, 3 succeed
    r1 = await guarded.on_invoke_tool(ctx, payload)
    assert "body" in r1
    r2 = await guarded.on_invoke_tool(ctx, payload)
    assert "body" in r2
    r3 = await guarded.on_invoke_tool(ctx, payload)
    assert "body" in r3

    # 4th attempt rejected
    r4 = await guarded.on_invoke_tool(ctx, payload)
    assert "TOOL_STALL_REJECTED" in r4
    assert len(seen) == 3  # invoke was not called on the 4th attempt
