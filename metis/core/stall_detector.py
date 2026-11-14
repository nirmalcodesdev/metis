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
_EMPTY_ECHO_RE = re.compile(
    r'(?:^|[;&])\s*echo\s*(?:["\']\s*["\']|\s*)\s*(?:[;&]|$)',
    re.IGNORECASE,
)
_SLEEP_CMD_RE = re.compile(
    r"(?:^|[;&])\s*sleep\s+\d+(\.\d+)?\s*(?:[;&]|$)",
    re.IGNORECASE,
)
_COMMENT_RE = re.compile(r"#[^\r\n]*$")
_TMP_FILE_RE = re.compile(
    r"/tmp/[a-zA-Z0-9_\-\.]+\.(?:html|txt|json|tmp|out|log|sh)"  # noqa: S108  # nosec B108
)
_CURL_NOISE_FLAGS_RE = re.compile(
    r"(?<=\s)-(?:[skvS]+)(?=\s|$)|\s--(?:silent|insecure|verbose)(?=\s|$)",
    re.IGNORECASE,
)
_WHITESPACE_RE = re.compile(r"\s+")
_DIGITS_RE = re.compile(r"\b\d+\b")
_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.IGNORECASE,
)
_LOCAL_UTIL_PREFIX_RE = re.compile(
    r"^\s*(?:echo|cat|tail|head|grep|less|more|ps|jobs|pwd|ls|which|cd|mkdir|touch)\b",
    re.IGNORECASE,
)

DEFAULT_WARN_THRESHOLD = 2
DEFAULT_REJECT_THRESHOLD = 3


def is_local_utility_or_polling_command(cmd: str) -> bool:
    """Return True if command is a local utility or log/status polling check."""
    if not cmd or not isinstance(cmd, str):
        return False
    norm = normalize_command(cmd)
    return bool(_LOCAL_UTIL_PREFIX_RE.match(norm))


is_polling_command = is_local_utility_or_polling_command


def normalize_command(cmd: str) -> str:
    """Normalize a shell command by stripping cosmetic banners, delays, comments, and temp files.

    Examples:
        echo "=== resend delete - 15th ==="; curl ... -o /tmp/m5.html
        and
        sleep 2; curl ... -o /tmp/m6.html; echo ""
        both normalize to the same canonical signature.
    """
    if not cmd or not isinstance(cmd, str):
        return ""

    s = cmd.strip()

    # Strip cosmetic echo banners like 'echo "=== resend delete - 15th ==="'
    s = _ECHO_BANNER_RE.sub("", s)

    # Strip empty echo commands
    s = _EMPTY_ECHO_RE.sub(";", s)

    # Strip sleep commands like 'sleep 2;' or '; sleep 1'
    s = _SLEEP_CMD_RE.sub(";", s)

    # Strip shell comments
    s = _COMMENT_RE.sub("", s)

    # Normalize temporary output file paths like /tmp/m5.html, /tmp/s.html
    s = _TMP_FILE_RE.sub("/tmp/NORM_FILE", s)  # noqa: S108  # nosec B108

    # Normalize cosmetic curl flags (-s, -k, -v, --silent, --insecure, --verbose)
    s = _CURL_NOISE_FLAGS_RE.sub(" ", s)

    # Normalize single-quoted URLs to double quotes
    s = re.sub(r"'(https?://[^']+)'", r'"\1"', s)

    # Normalize multiple whitespace, newlines, and trailing semicolons
    s = _WHITESPACE_RE.sub(" ", s).strip(" ;")
    s = re.sub(r";\s*;", ";", s)
    return s.strip(" ;")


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
    parsed_args = args
    if isinstance(args, str):
        stripped = args.strip()
        if stripped.startswith("{"):
            try:
                loaded = json.loads(stripped)
                if isinstance(loaded, dict):
                    parsed_args = loaded
            except (json.JSONDecodeError, TypeError):
                parsed_args = args

    if tool_name == "exec_command":
        cmd = ""
        if isinstance(parsed_args, dict):
            cmd = str(parsed_args.get("cmd") or parsed_args.get("command") or "")
        elif isinstance(parsed_args, str):
            cmd = parsed_args
        elif hasattr(parsed_args, "cmd"):
            cmd = str(parsed_args.cmd or "")
        return f"exec_command::{normalize_command(cmd)}"

    # For other tools, serialize normalized arguments
    if isinstance(parsed_args, dict):
        filtered = {
            k: v for k, v in parsed_args.items() if k not in ("session_id", "call_id", "timestamp")
        }
        args_str = json.dumps(filtered, sort_keys=True, default=str)
    elif isinstance(parsed_args, str):
        args_str = parsed_args.strip()
    else:
        args_str = str(parsed_args)

    return f"{tool_name}::{args_str}"


@dataclass
class _ActionRecord:
    action_sig: str
    outcome_sig: str
    count: int = 1
    call_id: str | None = None


@dataclass
class StallTracker:
    """Tracks consecutive actions and sliding-window tool frequency to prevent looping."""

    _agent_histories: dict[str, list[_ActionRecord]] = field(
        default_factory=lambda: defaultdict(list)
    )

    def record(
        self,
        agent_id: str,
        tool_name: str,
        args: Any,
        result: object,
        call_id: str | None = None,
    ) -> int:
        """Record an action execution and return the effective repeat count."""
        action_sig = normalize_tool_action(tool_name, args)
        outcome_sig = normalize_result_outcome(result)

        history = self._agent_histories[agent_id]
        if call_id and any(
            rec.call_id == call_id and rec.action_sig == action_sig for rec in history
        ):
            return self.get_repeat_count(agent_id, tool_name, args)

        if history and history[-1].action_sig == action_sig:
            history[-1].count += 1
            history[-1].outcome_sig = outcome_sig
            if call_id:
                history[-1].call_id = call_id
            return self.get_repeat_count(agent_id, tool_name, args)

        rec = _ActionRecord(
            action_sig=action_sig,
            outcome_sig=outcome_sig,
            count=1,
            call_id=call_id,
        )
        history.append(rec)
        if len(history) > 30:
            del history[:-30]
        return self.get_repeat_count(agent_id, tool_name, args)

    def get_repeat_count(self, agent_id: str, tool_name: str, args: Any) -> int:
        """Return the effective repeat count for this action.

        Considers both:
        1. Consecutive repetition at the tail of history.
        2. Sliding-window frequency across recent actions (detects alternating
           loops such as Tool A -> Tool B -> Tool A -> Tool B).
        """
        action_sig = normalize_tool_action(tool_name, args)
        history = self._agent_histories.get(agent_id, [])
        if not history:
            return 0

        # 1. Consecutive count if tail matches
        consecutive = 0
        if history[-1].action_sig == action_sig:
            consecutive = history[-1].count

        # 2. Sliding window frequency over the last 8 entries
        window = history[-8:]
        window_count = sum(rec.count for rec in window if rec.action_sig == action_sig)

        return max(consecutive, window_count)

    def should_reject(
        self,
        agent_id: str,
        tool_name: str,
        args: Any,
        threshold: int = DEFAULT_REJECT_THRESHOLD,
    ) -> bool:
        """Check if this action has been repeated >= threshold times.

        Local polling commands (reading logs, checking background process status)
        are explicitly exempt so genuine background monitoring is never rejected.
        """
        if tool_name == "exec_command":
            cmd_str = ""
            if isinstance(args, dict):
                cmd_str = str(args.get("cmd") or "")
            elif isinstance(args, str):
                try:
                    parsed = json.loads(args)
                    cmd_str = str(parsed.get("cmd") or "") if isinstance(parsed, dict) else args
                except (json.JSONDecodeError, TypeError):
                    cmd_str = args
            elif hasattr(args, "cmd"):
                cmd_str = str(args.cmd or "")
            if is_polling_command(cmd_str):
                return False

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

    def get_warning_message(self, tool_name: str, args: Any, count: int, outcome_sig: str) -> str:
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
