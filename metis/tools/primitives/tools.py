"""Shared Exploit Primitive & Leaked-Identifier Blackboard.

Allows discovery and recon agents to publish low-severity building blocks
(leaked UUIDs, tokens, open redirects, CSPT sinks, LFI file-read primitives,
CORS reflections, mass-assignment fields) so validation and exploitation
subagents can chain them into high-impact vulnerabilities.
Mirrored to ``{state_dir}/primitives.json``.
"""

from __future__ import annotations

import json
import logging
import tempfile
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents import function_tool


logger = logging.getLogger(__name__)

VALID_PRIMITIVE_TYPES: frozenset[str] = frozenset(
    {
        "leaked_uuid",
        "leaked_token",
        "leaked_secret",
        "open_redirect",
        "cspt_sink",
        "file_read_primitive",
        "cors_reflection",
        "mass_assignment_field",
        "ssrf_sink",
        "other",
    }
)

_CHAIN_SUGGESTIONS: dict[str, list[str]] = {
    "leaked_uuid": [
        "Supply this leaked UUID to IDOR/BOLA tests on object endpoints "
        "(satisfies attacker-acquisition proof).",
        "Test password-reset, profile-update, or order-lookup endpoints with this victim UUID.",
    ],
    "leaked_token": [
        "Replay this token against authenticated API endpoints or exchange it for a session.",
        "Inspect token claims/entropy and test whether it remains valid after logout or rotation.",
    ],
    "leaked_secret": [
        "Use leaked secret/key to sign forged session cookies (Flask/Rails/Express) or JWT tokens.",
        "Test leaked API credentials against internal/cloud endpoints or third-party integrations.",
    ],
    "open_redirect": [
        "Chain with OAuth/OIDC `redirect_uri` or `state` parameter to exfiltrate auth codes.",
        "Chain with server-side URL fetchers (SSRF) to bypass allowlists via HTTP 302 redirect.",
        "Chain with Client-Side Path Traversal (CSPT) to redirect browser `fetch()` calls.",
    ],
    "cspt_sink": [
        "CSPT-to-CSRF: Traverse path (`../../api/admin/...`) in state-changing browser `fetch`.",
        "CSPT-to-XSS: Traverse a GET `fetch` sink that renders JSON/HTML into the DOM.",
    ],
    "file_read_primitive": [
        "Read `/proc/self/environ`, `.env`, or `settings.py` to extract signing keys.",
        "Read application source files to uncover hidden admin routes and deserialization sinks.",
    ],
    "cors_reflection": [
        "Verify whether `Access-Control-Allow-Credentials: true` accompanies origin reflection.",
    ],
    "mass_assignment_field": [
        "Inject discovered model property (`role`, `is_admin`, `tenant_id`) into write requests.",
    ],
    "ssrf_sink": [
        "Probe cloud metadata (`169.254.169.254`), internal ports, or protocol wrappers.",
    ],
}

_primitives_storage: dict[str, dict[str, Any]] = {}
_primitives_lock = threading.RLock()
_primitives_path: Path | None = None


def clear_primitives() -> None:
    """Clear all stored primitives."""
    with _primitives_lock:
        _primitives_storage.clear()


def hydrate_primitives_from_disk(state_dir: Path) -> None:
    """Point the primitives blackboard at ``state_dir/primitives.json`` and load entries."""
    global _primitives_path  # noqa: PLW0603
    _primitives_path = state_dir / "primitives.json"
    with _primitives_lock:
        _primitives_storage.clear()
        if not _primitives_path.exists():
            return
        try:
            data = json.loads(_primitives_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception(
                "primitives.json at %s is unreadable; starting with empty store",
                _primitives_path,
            )
            return
        if not isinstance(data, dict):
            return
        _primitives_storage.update(
            {
                pid: entry
                for pid, entry in data.items()
                if isinstance(pid, str) and isinstance(entry, dict)
            }
        )
        logger.info(
            "primitives hydrated from %s (%d entr(ies))",
            _primitives_path,
            len(_primitives_storage),
        )


def _persist_locked() -> None:
    """Mirror the primitives blackboard to disk. Callers must hold ``_primitives_lock``."""
    path = _primitives_path
    if path is None:
        return
    try:
        payload = json.dumps(_primitives_storage, ensure_ascii=False, default=str)
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp.write(payload)
            tmp_path = Path(tmp.name)
        tmp_path.replace(path)
    except OSError:
        logger.exception("primitives persist to %s failed", path)


def get_primitives_snapshot() -> dict[str, dict[str, Any]]:
    """Return a copy of all recorded primitives."""
    with _primitives_lock:
        return {k: dict(v) for k, v in _primitives_storage.items()}


@function_tool(strict_mode=False)
def record_primitive(
    primitive_type: str,
    value: str,
    source_surface: str,
    description: str,
    http_exchange_id: str | None = None,
) -> str:
    """Record a reusable exploit primitive or leaked identifier on the shared blackboard.

    Use this whenever you discover a building block that is not a standalone
    high-severity vulnerability by itself, or that other agents need for chaining:
    leaked user/object UUIDs, tokens, secrets, open redirects, CSPT sinks,
    file-read primitives, CORS reflections, or mass-assignment fields.

    Args:
        primitive_type: Category of primitive (``leaked_uuid``, ``leaked_token``,
            ``leaked_secret``, ``open_redirect``, ``cspt_sink``, ``file_read_primitive``,
            ``cors_reflection``, ``mass_assignment_field``, ``ssrf_sink``, or ``other``).
        value: Exact artifact value (e.g. the leaked UUID string, redirect URL parameter,
            secret key, or sink expression).
        source_surface: Endpoint, URL, or file:line where the primitive was discovered.
        description: How the primitive is triggered or how another agent can acquire it.
        http_exchange_id: Optional Caido request ID demonstrating the primitive.
    """
    ptype = (primitive_type or "").strip().lower()
    if ptype not in VALID_PRIMITIVE_TYPES:
        valid_str = ", ".join(sorted(VALID_PRIMITIVE_TYPES))
        return json.dumps(
            {
                "success": False,
                "error": f"Invalid primitive_type '{primitive_type}'. Valid types: {valid_str}",
            }
        )
    val = (value or "").strip()
    surface = (source_surface or "").strip()
    desc = (description or "").strip()
    if not val or not surface or not desc:
        return json.dumps(
            {
                "success": False,
                "error": "value, source_surface, and description are required and cannot be empty",
            }
        )

    prim_id = f"prim-{uuid.uuid4().hex[:6]}"
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    suggestions = _CHAIN_SUGGESTIONS.get(
        ptype,
        ["Evaluate how this primitive can be chained with other surfaces."],
    )

    record: dict[str, Any] = {
        "id": prim_id,
        "primitive_type": ptype,
        "value": val,
        "source_surface": surface,
        "description": desc,
        "http_exchange_id": (http_exchange_id or "").strip() or None,
        "chain_suggestions": suggestions,
        "created_at": now,
    }
    with _primitives_lock:
        _primitives_storage[prim_id] = record
        _persist_locked()

    return json.dumps(
        {
            "success": True,
            "primitive_id": prim_id,
            "primitive": record,
            "chain_suggestions": suggestions,
        }
    )


@function_tool(strict_mode=False)
def list_primitives(
    primitive_type: str | None = None,
    surface_filter: str | None = None,
) -> str:
    """List recorded exploit primitives and leaked identifiers from the shared blackboard.

    Call this before ruling out UUID-based IDORs or when looking for building blocks
    to chain into higher-impact exploits (e.g. open redirects for SSRF/OAuth, leaked
    UUIDs/tokens, CSPT sinks, or leaked secrets).

    Args:
        primitive_type: Optional filter by category (e.g. ``leaked_uuid``, ``open_redirect``).
        surface_filter: Optional substring to filter by ``source_surface`` or ``value``.
    """
    with _primitives_lock:
        items = [dict(p) for p in _primitives_storage.values()]
    if primitive_type and primitive_type.strip():
        target_type = primitive_type.strip().lower()
        items = [p for p in items if p.get("primitive_type") == target_type]
    if surface_filter and surface_filter.strip():
        sub = surface_filter.strip().lower()
        items = [
            p
            for p in items
            if sub in str(p.get("source_surface") or "").lower()
            or sub in str(p.get("value") or "").lower()
        ]
    items.sort(key=lambda p: str(p.get("created_at") or ""))
    return json.dumps(
        {
            "success": True,
            "total_count": len(items),
            "primitives": items,
        }
    )
