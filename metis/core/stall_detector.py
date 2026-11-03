"""Advanced semantic stall and repetitive tool-call detector.

Prevents agents from falling into repetitive command loops where they repeat
identical or cosmetically varied commands (e.g. varying temp files or echo banners)
against targets that return dynamic unexploited baselines (such as counters,
timestamps, session nonces, or unmutated entity states).
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any


# Regex patterns for normalizing cosmetic variations in shell commands
_ECHO_BANNER_RE = re.compile(
    r'echo\s+["\']?={2,}[^"\';\n]*={2,}["\']?\s*;?',
    re.IGNORECASE,
)
_TMP_FILE_RE = re.compile(
    r"/tmp/[a-zA-Z0-9_\-\.]+\.(?:html|txt|json|tmp|out|log|sh)"  # noqa: S108
)
_WHITESPACE_RE = re.compile(r"\s+")
_DIGITS_RE = re.compile(r"\b\d+\b")
_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.IGNORECASE,
)

DEFAULT_WARN_THRESHOLD = 2
DEFAULT_REJECT_THRESHOLD = 3


def normalize_command(cmd: str) -> str:
    """Normalize a shell command by stripping cosmetic banners and variable file names.

    Examples:
        echo "=== resend delete - 15th ==="; curl ... -o /tmp/m5.html
        and
        echo "=== resend delete - 16th ==="; curl ... -o /tmp/m6.html
        both normalize to the same canonical signature.
    """
    if not cmd or not isinstance(cmd, str):
        return ""

    s = cmd.strip()

    # Strip cosmetic echo banners like 'echo "=== resend delete - 15th ==="'
    s = _ECHO_BANNER_RE.sub("", s)

    # Normalize temporary output file paths like /tmp/m5.html, /tmp/s.html
    s = _TMP_FILE_RE.sub("/tmp/NORM_FILE", s)  # noqa: S108

    # Normalize multiple whitespace, newlines, and trailing semicolons
    return _WHITESPACE_RE.sub(" ", s).strip(" ;")


def normalize_result_outcome(result: object, max_len: int = 250) -> str:
    """Normalize tool execution output by abstracting dynamic numbers and tokens.

    Ensures that responses returning dynamic counters, timestamps, nonces, or IDs
    are recognized as the same unexploited baseline response pattern.
    """
    if result is None:
        return "empty"

    raw = str(result).strip()
    if not raw:
        return "empty"

    preview = raw[:max_len]

    # Mask UUIDs
    preview = _UUID_RE.sub("<UUID>", preview)

    # Mask dynamic integers / counters across responses
    preview = _DIGITS_RE.sub("<NUM>", preview)

    # Collapse whitespace
    return _WHITESPACE_RE.sub(" ", preview).strip()


def normalize_tool_action(tool_name: str, args: Any) -> str:
    """Compute a canonical signature for a tool invocation."""
    if tool_name == "exec_command":
        cmd = ""
        if isinstance(args, dict):
            cmd = str(args.get("cmd") or "")
        elif isinstance(args, str):
            try:
                parsed = json.loads(args)
                cmd = str(parsed.get("cmd") or "") if isinstance(parsed, dict) else args
            except (json.JSONDecodeError, TypeError):
                cmd = args
        elif hasattr(args, "cmd"):
            cmd = str(args.cmd or "")
        return f"exec_command::{normalize_command(cmd)}"

    # For other tools, serialize normalized arguments
    if isinstance(args, dict):
        filtered = {
            k: v
            for k, v in args.items()
            if k not in ("session_id", "call_id", "timestamp")
        }
        args_str = json.dumps(filtered, sort_keys=True, default=str)
    elif isinstance(args, str):
        args_str = args.strip()
    else:
        args_str = str(args)

    return f"{tool_name}::{args_str}"


@dataclass
class _ActionRecord:
    action_sig: str
    outcome_sig: str
    count: int = 1


@dataclass
class StallTracker:
    """Tracks consecutive actions per agent to detect and prevent looping."""

    _agent_histories: dict[str, list[_ActionRecord]] = field(
        default_factory=lambda: defaultdict(list)
    )

    def record(
        self,
        agent_id: str,
        tool_name: str,
        args: Any,
        result: object,
    ) -> int:
        """Record an action execution and return the consecutive repeat count."""
        action_sig = normalize_tool_action(tool_name, args)
        outcome_sig = normalize_result_outcome(result)

        history = self._agent_histories[agent_id]
        if history and history[-1].action_sig == action_sig:
            history[-1].count += 1
            history[-1].outcome_sig = outcome_sig
            return history[-1].count

        rec = _ActionRecord(action_sig=action_sig, outcome_sig=outcome_sig, count=1)
        history.append(rec)
        if len(history) > 20:
            del history[:-20]
        return 1

    def get_repeat_count(self, agent_id: str, tool_name: str, args: Any) -> int:
        """Return the current consecutive count for this action if it matches the last action."""
        action_sig = normalize_tool_action(tool_name, args)
        history = self._agent_histories.get(agent_id, [])
        if history and history[-1].action_sig == action_sig:
            return history[-1].count
        return 0

    def should_reject(
        self,
        agent_id: str,
        tool_name: str,
        args: Any,
        threshold: int = DEFAULT_REJECT_THRESHOLD,
    ) -> bool:
        """Check if this action has been repeated >= threshold times consecutively."""
        return self.get_repeat_count(agent_id, tool_name, args) >= threshold

    def get_rejection_message(self, tool_name: str, args: Any, count: int) -> str:
        """Generate a hard intervention message explaining why repetition is blocked."""
        action_sig = normalize_tool_action(tool_name, args)
        return (
            f"TOOL_STALL_REJECTED: Duplicate execution blocked ({count} identical attempts).\n"
            f"Action: {action_sig}\n"
            "You have executed this exact or semantically identical command repeatedly without "
            "altering outcome (target consistently returned unexploited baseline output).\n"
            "Repeating the same failed command will not alter target state or validate the "
            "finding.\n\n"
            "MANDATORY REMEDIATION STEPS:\n"
            "1. Analyze why previous attempts failed: inspect response content, status codes, "
            "headers, and parser boundaries.\n"
            "2. Never mistake an HTTP 200 or baseline response for exploit success.\n"
            "3. Formulate a fundamentally different payload structure (test alternative "
            "encodings, serialization formats, parameter pollution, or parser differentials) "
            "or pivot to a different hypothesis/endpoint.\n"
            "Do NOT resend this payload."
        )

    def get_warning_message(
        self, tool_name: str, args: Any, count: int, outcome_sig: str
    ) -> str:
        """Generate an advisory warning before hard rejection."""
        action_sig = normalize_tool_action(tool_name, args)
        return (
            f"[STALL WARNING] You have invoked `{tool_name}` {count} consecutive times with "
            f"identical/near-identical payload ({action_sig}). Outcome: {outcome_sig}.\n"
            "The target is returning an unmutated baseline response. Stop repeating this probe: "
            "inspect response semantics, alter payload representation (e.g. test alternative "
            "encodings, parameter variations, or parser differentials), or pivot to a different "
            "endpoint/hypothesis. If repeated again, execution will be blocked."
        )

    def clear(self, agent_id: str | None = None) -> None:
        """Clear recorded history."""
        if agent_id:
            self._agent_histories.pop(agent_id, None)
        else:
            self._agent_histories.clear()


# Global default tracker
_GLOBAL_STALL_TRACKER = StallTracker()


def get_global_stall_tracker() -> StallTracker:
    return _GLOBAL_STALL_TRACKER
