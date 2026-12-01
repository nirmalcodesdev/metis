"""An operator stop is sticky: the engine cannot revive the agent by itself.

Field report: a scan's parent agent kept a stopped subagent alive by messaging
it, so the console showed "stopped" and then flipped back to a spinner. The
stop must survive peer messages, retries and status writes; only a message from
the operator clears it.
"""

from __future__ import annotations

import pytest

from metis.core.agents import AgentCoordinator


@pytest.mark.asyncio
async def test_operator_stop_blocks_peer_messages_and_revival() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "metis", parent_id=None)
    await coordinator.register("child", "OOB SQLi Solver", parent_id="root")

    await coordinator.cancel_descendants_graceful("child", operator=True)
    assert coordinator.statuses["child"] == "stopped"

    # A retry inside the engine must not flip the badge back on.
    await coordinator.mark_running("child")
    await coordinator.set_status("child", "waiting")
    assert coordinator.statuses["child"] == "stopped"

    # A parent/peer message is dropped instead of waking it.
    assert await coordinator.send("child", {"from": "root", "content": "continue"}) is False
    assert coordinator.statuses["child"] == "stopped"

    # The operator is the only one who can wake it again.
    assert await coordinator.send("child", {"from": "user", "content": "continue"}) is True
    assert coordinator.statuses["child"] == "waiting"


@pytest.mark.asyncio
async def test_operator_stop_is_scoped_to_the_stopped_subtree() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "metis", parent_id=None)
    await coordinator.register("coord", "Coordinator", parent_id="root")
    await coordinator.register("worker", "Worker", parent_id="coord")
    await coordinator.register("sibling", "Sibling", parent_id="root")

    await coordinator.cancel_descendants_graceful("coord", operator=True)
    assert coordinator.statuses["coord"] == "stopped"
    assert coordinator.statuses["worker"] == "stopped"
    assert coordinator.statuses["sibling"] == "running"

    # The sibling is untouched by the operator stop.
    assert await coordinator.send("sibling", {"from": "root", "content": "go"}) is True


@pytest.mark.asyncio
async def test_peer_messages_are_reported_to_the_listener() -> None:
    coordinator = AgentCoordinator()
    await coordinator.register("root", "metis", parent_id=None)
    await coordinator.register("child", "Solver", parent_id="root")

    seen: list[tuple[str, str, str]] = []
    coordinator.set_message_listener(
        lambda agent_id, message: seen.append(
            (agent_id, str(message.get("from")), str(message.get("content")))
        )
    )

    assert await coordinator.send("child", {"from": "root", "content": "status?"}) is True
    # The operator's own messages are recorded by the console, not replayed.
    assert await coordinator.send("child", {"from": "user", "content": "continue"}) is True

    assert seen == [("child", "root", "status?")]
