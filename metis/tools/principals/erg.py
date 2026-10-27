"""Entity Relationship Graph (ERG) and Omni-Zone ID Substitution Engine.

Enables multi-tenant authorization testing by tracking object ownership
across registered security principals and executing omni-zone identifier
substitutions across URL path segments, query strings, headers, and request bodies.
"""

from __future__ import annotations

import json
import logging
import re
import tempfile
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from agents import function_tool


logger = logging.getLogger(__name__)

CanaryCallback = Callable[[str, str], None]
_canary_callback: CanaryCallback | None = None


def register_canary_callback(callback: CanaryCallback) -> None:
    """Register a callback invoked when an entity is added to notify the principal store."""
    global _canary_callback  # noqa: PLW0603
    _canary_callback = callback

_erg_storage: dict[str, dict[str, Any]] = {}
_erg_relationships: list[dict[str, Any]] = []
_erg_lock = threading.RLock()
_erg_path: Path | None = None


def clear_erg() -> None:
    """Clear all stored ERG entities and relationships."""
    with _erg_lock:
        _erg_storage.clear()
        _erg_relationships.clear()


def hydrate_erg_from_disk(state_dir: Path) -> None:
    """Point ERG store at ``state_dir/erg_graph.json`` and load existing records."""
    global _erg_path  # noqa: PLW0603
    _erg_path = state_dir / "erg_graph.json"
    with _erg_lock:
        _erg_storage.clear()
        _erg_relationships.clear()
        if not _erg_path.exists():
            return
        try:
            data = json.loads(_erg_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception("erg_graph.json at %s is unreadable; starting clean", _erg_path)
            return
        if not isinstance(data, dict):
            return
        entities = data.get("entities") or {}
        if isinstance(entities, dict):
            _erg_storage.update(entities)
        rels = data.get("relationships") or []
        if isinstance(rels, list):
            _erg_relationships.extend(r for r in rels if isinstance(r, dict))
        logger.info(
            "ERG hydrated from %s (%d entities, %d relationships)",
            _erg_path,
            len(_erg_storage),
            len(_erg_relationships),
        )


def _persist_erg_locked() -> None:
    """Mirror ERG store to disk. Callers must hold ``_erg_lock``."""
    path = _erg_path
    if path is None:
        return
    try:
        payload = json.dumps(
            {
                "entities": _erg_storage,
                "relationships": _erg_relationships,
            },
            ensure_ascii=False,
            default=str,
        )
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
    except Exception:
        logger.exception("Failed to persist ERG to %s", path)


def add_entity(
    principal_name: str,
    entity_type: str,
    entity_id: str,
    attributes: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Register an entity for a principal and register entity_id as an owned canary."""
    p_name = (principal_name or "").strip().lower()
    e_type = (entity_type or "").strip().lower()
    e_id = (entity_id or "").strip()
    if not p_name or not e_type or not e_id:
        return {"success": False, "error": "principal_name, entity_type, and entity_id required"}

    key = f"{p_name}:{e_type}:{e_id}"
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    record: dict[str, Any] = {
        "id": e_id,
        "key": key,
        "principal": p_name,
        "entity_type": e_type,
        "attributes": dict(attributes or {}),
        "created_at": now,
    }

    with _erg_lock:
        _erg_storage[key] = record
        _persist_erg_locked()

    # Automatically register entity_id into the principal's owned_canaries
    if _canary_callback is not None:
        try:
            _canary_callback(p_name, e_id)
        except Exception:
            logger.exception("Failed to notify canary callback for %s:%s", p_name, e_id)

    return {"success": True, "entity": record}


@function_tool(strict_mode=False)
def record_principal_entity(
    principal_name: str,
    entity_type: str,
    entity_id: str,
    attributes: dict[str, Any] | None = None,
) -> str:
    """Record an object/resource identifier owned by a specific security principal.

    Adds the entity to the Entity Relationship Graph (ERG) and automatically
    registers ``entity_id`` as an owned canary for BOLA/IDOR detection.

    Args:
        principal_name: Name of the owner principal (e.g. ``user_b``, ``admin``).
        entity_type: Category of resource (e.g. ``invoice``, ``project``, ``workspace``, ``user``).
        entity_id: Concrete ID value (UUID, slug, or integer e.g. ``inv_9988``, ``1042``).
        attributes: Optional metadata dictionary (e.g. ``{"amount": 500, "role": "owner"}``).
    """
    res = add_entity(
        principal_name=principal_name,
        entity_type=entity_type,
        entity_id=entity_id,
        attributes=attributes,
    )
    return json.dumps(res, ensure_ascii=False, default=str)


@function_tool(strict_mode=False)
def list_principal_entities(
    principal_name: str | None = None,
    entity_type: str | None = None,
) -> str:
    """List recorded entities from the Entity Relationship Graph (ERG).

    Args:
        principal_name: Optional filter by owner principal name (e.g. ``user_b``).
        entity_type: Optional filter by entity type (e.g. ``invoice``, ``project``).
    """
    p_filter = (principal_name or "").strip().lower() if principal_name else None
    t_filter = (entity_type or "").strip().lower() if entity_type else None

    with _erg_lock:
        items = list(_erg_storage.values())

    if p_filter:
        items = [i for i in items if i.get("principal") == p_filter]
    if t_filter:
        items = [i for i in items if i.get("entity_type") == t_filter]

    items.sort(key=lambda x: str(x.get("created_at") or ""))
    return json.dumps(
        {
            "success": True,
            "total_count": len(items),
            "entities": items,
        },
        ensure_ascii=False,
        default=str,
    )


@function_tool(strict_mode=False)
def map_entity_relationship(
    parent_type: str,
    parent_id: str,
    relation: str,
    child_type: str,
    child_id: str,
) -> str:
    """Define a directed relationship between two entities in the ERG.

    Args:
        parent_type: Type of parent entity (e.g. ``organization``, ``user``).
        parent_id: Identifier of the parent entity.
        relation: Semantic relationship (e.g. ``owns``, ``contains``, ``member_of``).
        child_type: Type of child entity (e.g. ``project``, ``invoice``).
        child_id: Identifier of the child entity.
    """
    rel = {
        "parent_type": (parent_type or "").strip().lower(),
        "parent_id": (parent_id or "").strip(),
        "relation": (relation or "").strip().lower(),
        "child_type": (child_type or "").strip().lower(),
        "child_id": (child_id or "").strip(),
        "created_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    with _erg_lock:
        _erg_relationships.append(rel)
        _persist_erg_locked()
    return json.dumps({"success": True, "relationship": rel}, ensure_ascii=False)


def get_entities_for_principal(principal_name: str) -> list[dict[str, Any]]:
    """Retrieve all ERG entities owned by a principal."""
    p_clean = (principal_name or "").strip().lower()
    with _erg_lock:
        return [dict(e) for e in _erg_storage.values() if e.get("principal") == p_clean]


def _substitute_path_and_query(
    url: str,
    src_id: str,
    tgt_id: str,
    src_type: str,
    subs: list[dict[str, Any]],
) -> str:
    parsed = urlsplit(url)
    path = parsed.path
    query = parsed.query

    path_pattern = rf"(^|/){re.escape(src_id)}(/|$)"
    if re.search(path_pattern, path):
        path = re.sub(path_pattern, rf"\g<1>{tgt_id}\g<2>", path)
        subs.append(
            {
                "zone": "path",
                "entity_type": src_type,
                "from_id": src_id,
                "to_id": tgt_id,
            }
        )

    if query:
        qs = parse_qs(query, keep_blank_values=True)
        qs_modified = False
        for qk, qvals in qs.items():
            new_qvals = []
            for qv in qvals:
                if qv == src_id:
                    new_qvals.append(tgt_id)
                    qs_modified = True
                    subs.append(
                        {
                            "zone": "query",
                            "param": qk,
                            "entity_type": src_type,
                            "from_id": src_id,
                            "to_id": tgt_id,
                        }
                    )
                else:
                    new_qvals.append(qv)
            qs[qk] = new_qvals
        if qs_modified:
            query = urlencode(qs, doseq=True)

    return urlunsplit((parsed.scheme, parsed.netloc, path, query, parsed.fragment))


def _substitute_headers(
    headers: dict[str, str],
    src_id: str,
    tgt_id: str,
    src_type: str,
    subs: list[dict[str, Any]],
) -> dict[str, str]:
    mod_headers = dict(headers)
    for hk, hv in list(mod_headers.items()):
        if src_id in hv:
            mod_headers[hk] = hv.replace(src_id, tgt_id)
            subs.append(
                {
                    "zone": "header",
                    "header": hk,
                    "entity_type": src_type,
                    "from_id": src_id,
                    "to_id": tgt_id,
                }
            )
    return mod_headers


def _substitute_body(
    body: str | None,
    src_id: str,
    tgt_id: str,
    src_type: str,
    subs: list[dict[str, Any]],
) -> str | None:
    if not body or src_id not in body:
        return body

    try:
        parsed_json = json.loads(body)

        def _replace_in_json(obj: Any, s_id: str = src_id, t_id: str = tgt_id) -> Any:
            if isinstance(obj, dict):
                return {k: _replace_in_json(v, s_id, t_id) for k, v in obj.items()}
            if isinstance(obj, list):
                return [_replace_in_json(x, s_id, t_id) for x in obj]
            if str(obj) == s_id:
                return t_id if isinstance(obj, str) else type(obj)(t_id)
            return obj

        new_json = _replace_in_json(parsed_json)
        subs.append(
            {
                "zone": "body_json",
                "entity_type": src_type,
                "from_id": src_id,
                "to_id": tgt_id,
            }
        )
        return json.dumps(new_json)
    except (json.JSONDecodeError, TypeError, ValueError):
        subs.append(
            {
                "zone": "body_raw",
                "entity_type": src_type,
                "from_id": src_id,
                "to_id": tgt_id,
            }
        )
        return body.replace(src_id, tgt_id)


def substitute_omni_zone_ids(
    url: str,
    headers: dict[str, str],
    body: str | None,
    source_principal: str,
    target_principal: str,
) -> tuple[str, dict[str, str], str | None, list[dict[str, Any]]]:
    """Substitute source principal entity IDs with target principal entity IDs across 4 zones."""
    src_entities = get_entities_for_principal(source_principal)
    tgt_entities = get_entities_for_principal(target_principal)
    if not src_entities or not tgt_entities:
        return url, dict(headers), body, []

    tgt_by_type: dict[str, str] = {
        e["entity_type"]: e["id"] for e in tgt_entities if e.get("entity_type") and e.get("id")
    }

    substitutions: list[dict[str, Any]] = []
    mod_url = url
    mod_headers = dict(headers)
    mod_body = body

    for src in src_entities:
        src_type = src.get("entity_type", "")
        src_id = src.get("id", "")
        if not src_type or not src_id:
            continue
        tgt_id = tgt_by_type.get(src_type)
        if not tgt_id or tgt_id == src_id:
            continue

        mod_url = _substitute_path_and_query(mod_url, src_id, tgt_id, src_type, substitutions)
        mod_headers = _substitute_headers(mod_headers, src_id, tgt_id, src_type, substitutions)
        mod_body = _substitute_body(mod_body, src_id, tgt_id, src_type, substitutions)

    return mod_url, mod_headers, mod_body, substitutions
