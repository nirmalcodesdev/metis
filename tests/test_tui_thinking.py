from __future__ import annotations

import json
from types import SimpleNamespace

from agents.items import ResponseReasoningItem

from metis.config.models import model_supports_reasoning
from metis.interface.tui.live_view import TuiLiveView


def test_model_supports_reasoning() -> None:
    # Models with reasoning markers
    assert model_supports_reasoning("openai/start-plan/glm-5.3-flash")
    assert model_supports_reasoning("start-plan/glm-5.3-flash")
    assert model_supports_reasoning("deepseek/deepseek-reasoner")
    assert model_supports_reasoning("deepseek-reasoner")
    assert model_supports_reasoning("deepseek/deepseek-r1")
    assert model_supports_reasoning("openai/o1-mini")
    assert model_supports_reasoning("o1")
    assert model_supports_reasoning("openai/o3-mini")
    assert model_supports_reasoning("o3")
    assert model_supports_reasoning("custom/qwq-32b-preview")
    assert model_supports_reasoning("openrouter/anthropic/claude-3-7-sonnet:thinking")

    # Regular non-reasoning models
    assert not model_supports_reasoning("gpt-4o")
    assert not model_supports_reasoning("claude-3-5-sonnet-20241022")


def test_thinking_raw_delta_streaming_and_finalization() -> None:
    view = TuiLiveView()
    agent_id = "agent_1"

    # Delta 1
    event_1 = SimpleNamespace(
        type="raw_response_event",
        data=SimpleNamespace(type="response.reasoning.delta", delta="Investigating "),
    )
    view.ingest_sdk_event(agent_id, event_1)

    assert len(view.events) == 1
    event = view.events[0]
    assert event["type"] == "thinking"
    assert event["agent_id"] == agent_id
    assert event["data"]["content"] == "Investigating "
    assert event["data"]["status"] == "streaming"
    assert "duration_ms" in event["data"]
    assert event["version"] == 0

    # Delta 2
    event_2 = SimpleNamespace(
        type="raw_response_event",
        data=SimpleNamespace(
            type="response.reasoning.delta", delta="parameter reflection in search box."
        ),
    )
    view.ingest_sdk_event(agent_id, event_2)

    assert len(view.events) == 1
    assert event["data"]["content"] == "Investigating parameter reflection in search box."
    assert event["data"]["status"] == "streaming"
    assert event["version"] == 1

    # SDK reasoning_item finalizes the thought
    sdk_reasoning_item = SimpleNamespace(
        type="reasoning_item",
        raw_item=SimpleNamespace(
            content=[SimpleNamespace(text="Investigating parameter reflection in search box.")]
        ),
    )
    view.ingest_sdk_event(
        agent_id,
        SimpleNamespace(type="run_item_stream_event", item=sdk_reasoning_item),
    )

    assert len(view.events) == 1
    assert event["data"]["status"] == "completed"
    assert event["version"] == 2


def test_thinking_response_reasoning_item_sdk_event() -> None:
    view = TuiLiveView()
    agent_id = "agent_2"

    sdk_item = ResponseReasoningItem(
        id="r_1",
        summary=[],
        type="reasoning",
        content=[{"text": "Found reflected XSS sink in script tag", "type": "reasoning_text"}],
    )
    view.ingest_sdk_event(
        agent_id,
        SimpleNamespace(type="run_item_stream_event", item=sdk_item),
    )

    assert len(view.events) == 1
    event = view.events[0]
    assert event["type"] == "thinking"
    assert event["data"]["status"] == "completed"
    assert event["data"]["content"] == "Found reflected XSS sink in script tag"


def test_thinking_auto_finalizes_on_subsequent_assistant_message() -> None:
    view = TuiLiveView()
    agent_id = "agent_3"

    # Streaming thinking delta
    view.ingest_sdk_event(
        agent_id,
        SimpleNamespace(
            type="raw_response_event",
            data=SimpleNamespace(type="response.reasoning.delta", delta="Thinking deeply..."),
        ),
    )
    assert view.events[0]["data"]["status"] == "streaming"

    # Assistant output text starts
    view.ingest_sdk_event(
        agent_id,
        SimpleNamespace(
            type="raw_response_event",
            data=SimpleNamespace(
                type="response.output_text.delta", delta="I have analyzed the app."
            ),
        ),
    )

    # Thinking event must be finalized to "completed"
    assert view.events[0]["data"]["status"] == "completed"
    assert len(view.events) == 2
    assert view.events[1]["type"] == "chat"
    assert view.events[1]["data"]["role"] == "assistant"


def test_thinking_auto_finalizes_on_subsequent_tool_call() -> None:
    view = TuiLiveView()
    agent_id = "agent_4"

    # Streaming thinking delta
    view.ingest_sdk_event(
        agent_id,
        SimpleNamespace(
            type="raw_response_event",
            data=SimpleNamespace(type="response.reasoning.delta", delta="Let me run nmap..."),
        ),
    )
    assert view.events[0]["data"]["status"] == "streaming"

    # Tool call item arrives
    view.ingest_sdk_event(
        agent_id,
        SimpleNamespace(
            type="run_item_stream_event",
            item=SimpleNamespace(
                type="tool_call_item",
                raw_item={
                    "name": "exec_command",
                    "arguments": json.dumps({"cmd": "nmap -p 80 localhost"}),
                    "id": "call_99",
                },
            ),
        ),
    )

    # Thinking event must be completed
    assert view.events[0]["data"]["status"] == "completed"
    assert len(view.events) == 2
    assert view.events[1]["type"] == "tool"


def test_thinking_session_history_hydration() -> None:
    view = TuiLiveView()
    agent_id = "agent_5"

    history_item = {
        "type": "reasoning",
        "content": [{"text": "Replayed reasoning process from database"}],
        "duration_ms": 1500,
    }

    view._ingest_session_history_item(
        agent_id,
        history_item,
        timestamp="2026-01-01T00:00:00+00:00",
    )

    assert len(view.events) == 1
    event = view.events[0]
    assert event["type"] == "thinking"
    assert event["data"]["status"] == "completed"
    assert event["data"]["content"] == "Replayed reasoning process from database"
    assert event["data"]["duration_ms"] == 1500



def test_thinking_reasoning_summary_text_delta_streaming() -> None:
    """Verifies that response.reasoning_summary_text.delta streams live tokens."""
    view = TuiLiveView()
    agent_id = "agent_6"

    # Streaming chunks via response.reasoning_summary_text.delta
    event_1 = SimpleNamespace(
        type="raw_response_event",
        data=SimpleNamespace(
            type="response.reasoning_summary_text.delta",
            delta="Let me analyze the request flow.",
        ),
    )
    view.ingest_sdk_event(agent_id, event_1)

    assert len(view.events) == 1
    event = view.events[0]
    assert event["type"] == "thinking"
    assert event["data"]["status"] == "streaming"
    assert event["data"]["content"] == "Let me analyze the request flow."

    # Second token chunk
    event_2 = SimpleNamespace(
        type="raw_response_event",
        data=SimpleNamespace(
            type="response.reasoning_summary_text.delta",
            delta=" Parameter 'q' is reflected.",
        ),
    )
    view.ingest_sdk_event(agent_id, event_2)

    assert len(view.events) == 1
    expected = "Let me analyze the request flow. Parameter 'q' is reflected."
    assert event["data"]["content"] == expected
    assert event["data"]["status"] == "streaming"

    # Done event signals reasoning finished
    done_event = SimpleNamespace(
        type="raw_response_event",
        data=SimpleNamespace(type="response.reasoning_summary_part.done"),
    )
    view.ingest_sdk_event(agent_id, done_event)

    assert event["data"]["status"] == "completed"
    assert len(view.events) == 1

    # SDK reasoning_item_created arrives with full content: must not create duplicate
    sdk_reasoning_item = SimpleNamespace(
        type="reasoning_item",
        raw_item=SimpleNamespace(
            content=[
                SimpleNamespace(
                    text="Let me analyze the request flow. Parameter 'q' is reflected."
                )
            ]
        ),
    )
    view.ingest_sdk_event(
        agent_id,
        SimpleNamespace(type="run_item_stream_event", item=sdk_reasoning_item),
    )

    assert len(view.events) == 1
    assert event["data"]["status"] == "completed"
    expected = "Let me analyze the request flow. Parameter 'q' is reflected."
    assert event["data"]["content"] == expected


def test_thinking_raw_chat_completion_chunk_reasoning_content() -> None:
    """Verifies that raw ChatCompletionChunk with reasoning_content streams properly."""
    view = TuiLiveView()
    agent_id = "agent_7"

    chunk_1 = SimpleNamespace(
        type="raw_response_event",
        data=SimpleNamespace(
            choices=[
                SimpleNamespace(
                    delta=SimpleNamespace(reasoning_content="Deobfuscating script..."),
                )
            ]
        ),
    )
    view.ingest_sdk_event(agent_id, chunk_1)

    assert len(view.events) == 1
    event = view.events[0]
    assert event["type"] == "thinking"
    assert event["data"]["status"] == "streaming"
    assert event["data"]["content"] == "Deobfuscating script..."

    # Follow-up assistant content chunk in raw chunk
    chunk_2 = SimpleNamespace(
        type="raw_response_event",
        data=SimpleNamespace(
            choices=[
                SimpleNamespace(
                    delta=SimpleNamespace(content="The script contains an eval call."),
                )
            ]
        ),
    )
    view.ingest_sdk_event(agent_id, chunk_2)

    # Thinking event must be finalized, and assistant message event created
    assert event["data"]["status"] == "completed"
    assert len(view.events) == 2
    assert view.events[1]["type"] == "chat"
    assert view.events[1]["data"]["role"] == "assistant"
    assert view.events[1]["data"]["content"] == "The script contains an eval call."
