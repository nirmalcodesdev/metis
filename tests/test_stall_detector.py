from __future__ import annotations

from metis.core.stall_detector import (
    StallTracker,
    normalize_command,
    normalize_result_outcome,
)


def test_normalize_command_strips_echo_banners_and_temp_files() -> None:
    path_param = (
        "path=http://localhost/admin/delete?username=carlos"
    )
    endpoint = "http://stock.weliketoshop.net:8080/product/nextProduct"
    cmd15 = (
        'echo "=== resend delete - 15th ==="; '
        'curl -sk -X POST "https://target.net/product/stock" -d "productId=1&storeId=1" '
        f'--data-urlencode "stockApi={endpoint}?{path_param}" '
        '-o /tmp/m5.html -w "code=%{http_code} size=%{size_download}\\n"; cat /tmp/m5.html; echo; '
        'curl -sk "https://target.net/" | grep -o "is-solved\\|is-notsolved"'
    )

    cmd16 = (
        'echo "=== resend delete - 16th ==="; '
        'curl -sk -X POST "https://target.net/product/stock" -d "productId=1&storeId=1" '
        f'--data-urlencode "stockApi={endpoint}?{path_param}" '
        '-o /tmp/m6.html -w "code=%{http_code} size=%{size_download}\\n"; cat /tmp/m6.html; echo; '
        'curl -sk "https://target.net/" | grep -o "is-solved\\|is-notsolved"'
    )

    cmd17 = (
        'echo "=== resend delete - 17th ==="; '
        'curl -sk -X POST "https://target.net/product/stock" -d "productId=1&storeId=1" '
        f'--data-urlencode "stockApi={endpoint}?{path_param}" '
        '-o /tmp/m7.html -w "code=%{http_code} size=%{size_download}\\n"; cat /tmp/m7.html; echo; '
        'curl -sk "https://target.net/" | grep -o "is-solved\\|is-notsolved"'
    )

    sig15 = normalize_command(cmd15)
    sig16 = normalize_command(cmd16)
    sig17 = normalize_command(cmd17)

    assert sig15 == sig16 == sig17
    assert "/tmp/NORM_FILE" in sig15  # noqa: S108
    assert "resend delete" not in sig15


def test_normalize_result_outcome_abstracts_dynamic_stock_counts() -> None:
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
    agent_id = "agent_attacker"
    tool_name = "exec_command"

    cmd = {
        "cmd": 'show "http://localhost@stock.weliketoshop.net:8080/admin%253f?productId=1&storeId=1"'
    }

    # First attempt
    count1 = tracker.record(agent_id, tool_name, cmd, "code=200 size=3 body=282")
    assert count1 == 1
    assert not tracker.should_reject(agent_id, tool_name, cmd)

    # Second attempt (stock count changed from 282 to 790)
    count2 = tracker.record(agent_id, tool_name, cmd, "code=200 size=3 body=790")
    assert count2 == 2
    assert not tracker.should_reject(agent_id, tool_name, cmd)

    # Third attempt: count reaches 3, next execution is rejected
    count3 = tracker.record(agent_id, tool_name, cmd, "code=200 size=3 body=463")
    assert count3 == 3
    assert tracker.should_reject(agent_id, tool_name, cmd)

    msg = tracker.get_rejection_message(tool_name, cmd, count3)
    assert "TOOL_STALL_REJECTED" in msg
    assert "Duplicate execution blocked" in msg
