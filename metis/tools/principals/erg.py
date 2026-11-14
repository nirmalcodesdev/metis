"""Entity Relationship Graph (ERG) and Omni-Zone ID Substitution Engine.

Enables multi-tenant authorization testing by tracking object ownership
across registered security principals and executing omni-zone identifier
substitutions across URL path segments, query strings, headers, and request bodies.
"""

from __future__ import annotations

import base64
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

_CONTAINER_ENTITY_TYPES: frozenset[str] = frozenset(
    {
        "org",
        "organization",
        "tenant",
        "workspace",
        "team",
        "company",
        "account",
        "environment",
        "division",
        "space",
    }
)

_ENTITY_TYPE_ALIASES: dict[str, str] = {
    "orgs": "organization",
    "org": "organization",
    "organizations": "organization",
    "organization_id": "organization",
    "org_id": "organization",
    "orgid": "organization",
    "organizationid": "organization",
    "tenants": "tenant",
    "tenant_id": "tenant",
    "tenantid": "tenant",
    "workspaces": "workspace",
    "workspace_id": "workspace",
    "workspaceid": "workspace",
    "teams": "team",
    "team_id": "team",
    "teamid": "team",
    "accounts": "account",
    "account_id": "account",
    "accountid": "account",
    "users": "user",
    "user_id": "user",
    "userid": "user",
    "members": "member",
    "member_id": "member",
    "invoices": "invoice",
    "invoice_id": "invoice",
    "projects": "project",
    "project_id": "project",
    "documents": "document",
    "document_id": "document",
    "doc_id": "document",
    "files": "file",
    "file_id": "file",
    "webhooks": "webhook",
    "webhook_id": "webhook",
    "comments": "comment",
    "comment_id": "comment",
    "orders": "order",
    "order_id": "order",
    "reports": "report",
    "report_id": "report",
    "templates": "template",
    "template_id": "template",
    "folders": "folder",
    "folder_id": "folder",
    "keys": "api_key",
    "api_keys": "api_key",
    "apikey_id": "api_key",
}


def normalize_entity_type(raw_type: str) -> str:
    """Normalize an entity type label (e.g. ``org_id`` or ``organizations`` -> ``organization``)."""
    clean = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", (raw_type or "").strip()).lower()
    clean = clean.strip("_- /")
    if clean in _ENTITY_TYPE_ALIASES:
        return _ENTITY_TYPE_ALIASES[clean]
    for suffix in ("_ids", "_id", "_uuid", "_guid", "_slug", "_key"):
        if clean.endswith(suffix) and len(clean) > len(suffix):
            stem = clean[: -len(suffix)]
            return _ENTITY_TYPE_ALIASES.get(stem, stem)
    if clean.endswith("ies") and len(clean) > 4:
        stem = clean[:-3] + "y"
        return _ENTITY_TYPE_ALIASES.get(stem, stem)
    if clean.endswith("s") and not clean.endswith("ss") and len(clean) > 3:
        stem = clean[:-1]
        return _ENTITY_TYPE_ALIASES.get(stem, stem)
    return clean or "resource"


def is_container_entity_type(entity_type: str) -> bool:
    """Return True if the entity type represents a high-level tenant/container boundary."""
    norm = normalize_entity_type(entity_type)
    return norm in _CONTAINER_ENTITY_TYPES


def build_encoded_id_variants(entity_type: str, raw_id: str) -> list[tuple[str, str]]:
    """Generate Relay Base64 and Global ID variants for an (entity_type, raw_id) pair.

    Returns a list of ``(variant_label, encoded_value)`` tuples.
    """
    norm_type = normalize_entity_type(raw_type=entity_type)
    cap_type = "".join(part.capitalize() for part in norm_type.split("_"))
    variants: list[tuple[str, str]] = [("raw", raw_id)]

    # If raw_id is already a Relay Base64 token (e.g. Base64("Invoice:1042")), decode inner ID
    try:
        padded = raw_id + "=" * (-len(raw_id) % 4)
        decoded = base64.b64decode(padded, validate=True).decode("utf-8")
        if ":" in decoded or decoded.startswith("gid://"):
            variants.append(("decoded_inner", decoded.rsplit(":", 1)[-1].rsplit("/", 1)[-1]))
    except Exception:  # noqa: BLE001, S110  # nosec B110
        pass

    for prefix in (cap_type, norm_type, norm_type.upper()):
        relay_str = f"{prefix}:{raw_id}"
        b64_std = base64.b64encode(relay_str.encode("utf-8")).decode("ascii")
        b64_unpadded = b64_std.rstrip("=")
        variants.append((f"relay_b64:{prefix}", b64_std))
        if b64_unpadded != b64_std:
            variants.append((f"relay_b64_unpadded:{prefix}", b64_unpadded))

        gid_str = f"gid://app/{prefix}/{raw_id}"
        gid_b64 = base64.b64encode(gid_str.encode("utf-8")).decode("ascii")
        variants.append((f"gid_b64:{prefix}", gid_b64))

    return variants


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


def get_erg_snapshot() -> dict[str, Any]:
    """Return a thread-safe snapshot of recorded ERG entities and relationships."""
    with _erg_lock:
        return {
            "entities": [dict(e) for e in _erg_storage.values()],
            "relationships": [dict(r) for r in _erg_relationships],
        }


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

    canonical = normalize_entity_type(e_type)
    key = f"{p_name}:{e_type}:{e_id}"
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    record: dict[str, Any] = {
        "id": e_id,
        "key": key,
        "principal": p_name,
        "entity_type": e_type,
        "canonical_type": canonical,
        "is_container": is_container_entity_type(canonical),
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
    *,
    array_piggyback: bool = False,
) -> str | None:
    if not body or src_id not in body:
        return body

    try:
        parsed_json = json.loads(body)

        def _replace_in_json(obj: Any, s_id: str = src_id, t_id: str = tgt_id) -> Any:  # noqa: PLR0911
            if isinstance(obj, dict):
                return {k: _replace_in_json(v, s_id, t_id) for k, v in obj.items()}
            if isinstance(obj, list):
                if array_piggyback and any(str(x) == s_id for x in obj):
                    out_list = list(obj)
                    typed_t = (
                        int(t_id)
                        if (t_id.isdigit() and any(isinstance(x, int) for x in obj))
                        else t_id
                    )
                    if typed_t not in out_list:
                        out_list.append(typed_t)
                    return out_list
                return [_replace_in_json(x, s_id, t_id) for x in obj]
            if str(obj) == s_id:
                if array_piggyback:
                    return [obj, t_id if isinstance(obj, str) else type(obj)(t_id)]
                return t_id if isinstance(obj, str) else type(obj)(t_id)
            if isinstance(obj, str) and s_id in obj:
                return obj.replace(s_id, t_id)
            return obj

        new_json = _replace_in_json(parsed_json)
        subs.append(
            {
                "zone": "body_json_piggyback" if array_piggyback else "body_json",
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
    *,
    mode: str = "all",
) -> tuple[str, dict[str, str], str | None, list[dict[str, Any]]]:
    """Substitute source principal entity IDs with target principal entity IDs across 4 zones.

    Args:
        url: Request URL.
        headers: Request headers dict.
        body: Optional request body string.
        source_principal: Principal whose IDs currently appear in the request.
        target_principal: Principal whose IDs should be substituted in.
        mode: Substitution strategy:
            - ``"all"``: Swap all matching entity types (default).
            - ``"container_only"``: Swap ONLY tenant/container IDs (e.g. ``org_b -> org_a``)
              while keeping leaf resource IDs intact to bypass tenant middleware chokepoints.
            - ``"leaf_only"``: Swap ONLY leaf resource IDs while keeping container IDs intact.
            - ``"array_piggyback"``: Append target leaf IDs alongside source IDs ``[src_id, tgt_id]``.
    """
    src_entities = get_entities_for_principal(source_principal)
    tgt_entities = get_entities_for_principal(target_principal)
    if not src_entities or not tgt_entities:
        return url, dict(headers), body, []

    tgt_by_exact: dict[str, str] = {}
    tgt_by_canonical: dict[str, str] = {}
    for e in tgt_entities:
        et = str(e.get("entity_type") or "").strip().lower()
        eid = str(e.get("id") or "").strip()
        if et and eid:
            tgt_by_exact[et] = eid
            tgt_by_canonical[normalize_entity_type(et)] = eid

    substitutions: list[dict[str, Any]] = []
    mod_url = url
    mod_headers = dict(headers)
    mod_body = body
    norm_mode = (mode or "all").strip().lower()

    for src in src_entities:
        src_type = str(src.get("entity_type") or "").strip().lower()
        src_id = str(src.get("id") or "").strip()
        if not src_type or not src_id:
            continue

        is_cont = is_container_entity_type(src_type)
        if norm_mode == "container_only" and not is_cont:
            continue
        if norm_mode in ("leaf_only", "array_piggyback") and is_cont:
            continue

        tgt_id = tgt_by_exact.get(src_type) or tgt_by_canonical.get(normalize_entity_type(src_type))
        if not tgt_id or tgt_id == src_id:
            continue

        src_variants = dict(build_encoded_id_variants(src_type, src_id))
        tgt_variants = dict(build_encoded_id_variants(src_type, tgt_id))

        for var_key, s_val in src_variants.items():
            t_val = tgt_variants.get(var_key)
            if not s_val or not t_val or s_val == t_val:
                continue
            mod_url = _substitute_path_and_query(mod_url, s_val, t_val, src_type, substitutions)
            mod_headers = _substitute_headers(mod_headers, s_val, t_val, src_type, substitutions)
            mod_body = _substitute_body(
                mod_body,
                s_val,
                t_val,
                src_type,
                substitutions,
                array_piggyback=(norm_mode == "array_piggyback" and var_key == "raw"),
            )

    return mod_url, mod_headers, mod_body, substitutions


_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_PREFIXED_ID_RE = re.compile(r"^[a-zA-Z]{2,10}_[a-zA-Z0-9]{3,36}$")
_EMAIL_RE = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")
_ID_KEY_RE = re.compile(r"(?:^id$|_id$|Id$|_uuid$|Uuid$)", re.IGNORECASE)
_CANARY_KEY_RE = re.compile(
    r"(?:email|username|full_name|display_name|phone|secret|api_key|ssn|iban|tax_id)",
    re.IGNORECASE,
)


def extract_entities_from_payload(
    url: str,
    response_body: str | None,
) -> tuple[list[dict[str, str]], list[str]]:
    """Automatically harvest (entity_type, entity_id) pairs and private canaries from HTTP traffic."""
    discovered_entities: list[dict[str, str]] = []
    discovered_canaries: list[str] = []
    seen_entities: set[tuple[str, str]] = set()

    parsed = urlsplit(url)
    segments = [s for s in parsed.path.split("/") if s]
    for idx, seg in enumerate(segments):
        if idx > 0 and (
            _UUID_RE.match(seg)
            or _PREFIXED_ID_RE.match(seg)
            or (seg.isdigit() and 1 <= len(seg) <= 18)
        ):
            prev_seg = segments[idx - 1]
            if prev_seg.lower() not in ("api", "v1", "v2", "v3", "v4", "rest", "graphql"):
                etype = normalize_entity_type(prev_seg)
                if (etype, seg) not in seen_entities:
                    seen_entities.add((etype, seg))
                    discovered_entities.append({"entity_type": etype, "entity_id": seg})

    if not response_body:
        return discovered_entities, discovered_canaries

    try:
        data = json.loads(response_body)
    except (json.JSONDecodeError, TypeError, ValueError):
        return discovered_entities, discovered_canaries

    root_context = normalize_entity_type(segments[-1]) if segments else "resource"
    if root_context in ("api", "v1", "v2", "v3", "graphql", "me", "profile"):
        root_context = "user"

    def _walk(node: Any, parent_key: str, depth: int = 0) -> None:
        if depth > 7:
            return
        if isinstance(node, dict):
            typename = str(node.get("__typename") or node.get("object") or "").strip()
            ctx_type = normalize_entity_type(typename or parent_key or root_context)
            for k, v in node.items():
                if isinstance(v, str | int) and not isinstance(v, bool):
                    sval = str(v).strip()
                    if not sval or len(sval) > 120:
                        continue
                    if _ID_KEY_RE.search(k):
                        etype = ctx_type if k.lower() == "id" else normalize_entity_type(k)
                        if (
                            _UUID_RE.match(sval)
                            or _PREFIXED_ID_RE.match(sval)
                            or (sval.isdigit() and 1 <= len(sval) <= 18)
                            or sval.startswith("gid://")
                            or len(sval) >= 6
                        ) and (etype, sval) not in seen_entities:
                            seen_entities.add((etype, sval))
                            discovered_entities.append({"entity_type": etype, "entity_id": sval})
                    elif _CANARY_KEY_RE.search(k) or _EMAIL_RE.match(sval):
                        if len(sval) >= 5 and sval not in discovered_canaries:
                            discovered_canaries.append(sval)
                elif isinstance(v, dict | list):
                    _walk(
                        v,
                        k
                        if k not in ("data", "items", "results", "nodes", "edges")
                        else parent_key,
                        depth + 1,
                    )
        elif isinstance(node, list):
            for item in node[:25]:
                _walk(item, parent_key, depth + 1)

    _walk(data, root_context)
    return discovered_entities, discovered_canaries


_DEFAULT_FK_KEYS: frozenset[str] = frozenset(
    {
        "template_id",
        "source_id",
        "parent_id",
        "folder_id",
        "attachment_id",
        "document_id",
        "invoice_id",
        "project_id",
        "clone_from",
        "clone_from_id",
        "copy_from_id",
        "target_id",
        "resource_id",
        "item_id",
        "address_id",
        "shipping_address_id",
        "billing_address_id",
        "payment_method_id",
        "card_id",
        "file_id",
        "webhook_id",
        "report_id",
    }
)


def get_cross_principal_fk_candidates(
    owner_principal: str,
    body: str | None,
    foreign_key_fields: list[str] | None = None,
) -> tuple[str | None, list[dict[str, Any]]]:
    """Inject owner principal entity IDs into matching top-level and nested JSON foreign-key fields.

    Matches JSON keys by canonical entity type (e.g. ``invoice_id -> invoice``) against
    ``owner_principal``'s recorded ERG entities, falling back to the primary leaf entity
    for generic relational keys (e.g. ``source_id``, ``parent_id``, ``target_id``).
    """
    if not body:
        return body, []
    owner_entities = get_entities_for_principal(owner_principal)
    if not owner_entities:
        return body, []

    try:
        parsed_json = json.loads(body)
    except (json.JSONDecodeError, TypeError, ValueError):
        return body, []

    leaf_entities = [e for e in owner_entities if not e.get("is_container")] or owner_entities
    default_vid = str(leaf_entities[0]["id"])
    by_canonical: dict[str, str] = {}
    for ent in owner_entities:
        et = str(ent.get("entity_type") or "").strip().lower()
        eid = str(ent.get("id") or "").strip()
        if et and eid:
            by_canonical.setdefault(normalize_entity_type(et), eid)
            by_canonical.setdefault(et, eid)

    explicit_fields = {f.strip() for f in (foreign_key_fields or []) if f and f.strip()}
    candidate_keys = _DEFAULT_FK_KEYS | explicit_fields
    fk_subs: list[dict[str, Any]] = []

    def _mutate_node(node: Any, path_prefix: str = "") -> Any:
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                field_path = f"{path_prefix}.{k}" if path_prefix else k
                norm_k = normalize_entity_type(k)
                matched_vid = by_canonical.get(norm_k) or by_canonical.get(k.lower())
                is_fk_slot = (
                    k in candidate_keys
                    or field_path in explicit_fields
                    or (_ID_KEY_RE.search(k) is not None and matched_vid is not None)
                )
                if isinstance(v, dict | list):
                    out[k] = _mutate_node(v, field_path)
                elif is_fk_slot:
                    target_vid = matched_vid or default_vid
                    if str(v) != target_vid:
                        out[k] = (
                            int(target_vid)
                            if (
                                isinstance(v, int)
                                and not isinstance(v, bool)
                                and target_vid.isdigit()
                            )
                            else target_vid
                        )
                        fk_subs.append(
                            {
                                "zone": "body_fk",
                                "field": field_path,
                                "entity_type": norm_k,
                                "from": v,
                                "to": target_vid,
                            }
                        )
                    else:
                        out[k] = v
                else:
                    out[k] = v
            return out
        if isinstance(node, list):
            return [_mutate_node(item, f"{path_prefix}[{idx}]") for idx, item in enumerate(node)]
        return node

    mutated = _mutate_node(parsed_json)
    if isinstance(mutated, dict) and explicit_fields:
        for extra_fk in explicit_fields:
            if "." not in extra_fk and extra_fk not in mutated:
                norm_fk = normalize_entity_type(extra_fk)
                target_vid = by_canonical.get(norm_fk) or default_vid
                mutated[extra_fk] = target_vid
                fk_subs.append(
                    {
                        "zone": "body_fk",
                        "field": extra_fk,
                        "entity_type": norm_fk,
                        "from": None,
                        "to": target_vid,
                    }
                )

    if not fk_subs:
        return body, []
    return json.dumps(mutated), fk_subs
