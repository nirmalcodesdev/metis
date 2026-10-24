"""Principal session registry and differential authorization verification tools.

Enables cross-agent sharing of authenticated sessions (``user_a``, ``user_b``,
``admin``), active Caido replay across registered principals, and deterministic
evaluation of horizontal/vertical access control (IDOR/BOLA/BFLA) probes while
filtering out public-endpoint and empty-collection false positives.
"""

from __future__ import annotations

import json
import logging
import tempfile
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents import RunContextWrapper, function_tool

from metis.tools.proxy import caido_api
from metis.tools.proxy.tools import _call as _caido_call
from metis.tools.proxy.tools import _ctx_client


logger = logging.getLogger(__name__)

_principals_storage: dict[str, dict[str, Any]] = {}
_principals_lock = threading.RLock()
_principals_path: Path | None = None

_AUTH_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)


def clear_principals() -> None:
    """Clear all registered principals."""
    with _principals_lock:
        _principals_storage.clear()


def hydrate_principals_from_disk(state_dir: Path) -> None:
    """Point the principals store at ``state_dir/principals.json`` and load existing entries."""
    global _principals_path  # noqa: PLW0603
    _principals_path = state_dir / "principals.json"
    with _principals_lock:
        _principals_storage.clear()
        if not _principals_path.exists():
            return
        try:
            data = json.loads(_principals_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception(
                "principals.json at %s is unreadable; starting with empty store",
                _principals_path,
            )
            return
        if not isinstance(data, dict):
            return
        _principals_storage.update(
            {
                key.lower(): entry
                for key, entry in data.items()
                if isinstance(key, str) and isinstance(entry, dict)
            }
        )
        logger.info(
            "principals hydrated from %s (%d entr(ies))",
            _principals_path,
            len(_principals_storage),
        )


def _persist_locked() -> None:
    """Mirror the principals store to disk. Callers must hold ``_principals_lock``."""
    path = _principals_path
    if path is None:
        return
    try:
        payload = json.dumps(_principals_storage, ensure_ascii=False, default=str)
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
        logger.exception("principals persist to %s failed", path)


def get_principal_record(name: str) -> dict[str, Any] | None:
    """Return a copy of a registered principal by name."""
    with _principals_lock:
        rec = _principals_storage.get((name or "").strip().lower())
        return dict(rec) if rec is not None else None


def get_principals_snapshot() -> dict[str, dict[str, Any]]:
    """Return a snapshot of all registered principals."""
    with _principals_lock:
        return {k: dict(v) for k, v in _principals_storage.items()}


def restore_principals_snapshot(snapshot: dict[str, dict[str, Any]] | None) -> None:
    """Restore principals from a persisted snapshot."""
    with _principals_lock:
        _principals_storage.clear()
        if snapshot and isinstance(snapshot, dict):
            for k, v in snapshot.items():
                if isinstance(v, dict):
                    _principals_storage[str(k).lower()] = dict(v)
        _persist_locked()


def _is_empty_collection_body(body: str) -> bool:
    """Detect silent authorization filtering (e.g. ``[]``, ``{"data": []}``, ``null``)."""
    stripped = (body or "").strip()
    if not stripped or stripped in {"[]", "{}", "null"}:
        return True
    try:
        parsed = json.loads(stripped)
    except (TypeError, ValueError):
        return False
    if parsed in ([], {}, None):
        return True
    if isinstance(parsed, dict):
        for key in ("data", "items", "results", "records", "nodes", "edges"):
            if key in parsed and parsed[key] in ([], {}, None):
                return True
    return False


def _classify_2xx_probe(
    *,
    owner_status: int,
    owner_body: str,
    attacker_status: int,
    attacker_body: str,
    unauth_status: int | None,
    unauth_body: str | None,
    canaries: list[str],
    leaked_canaries: list[str],
    unauth_canaries: list[str],
) -> dict[str, Any] | None:
    if _is_empty_collection_body(attacker_body) and not _is_empty_collection_body(owner_body):
        return {
            "verdict": "false_positive_silent_enforcement",
            "is_vulnerable": False,
            "reason": (
                "Attacker received 2xx with an empty collection/null body while owner "
                "received populated data (silent row-level filtering)."
            ),
            "leaked_canaries": [],
        }

    if (
        unauth_status is not None
        and 200 <= unauth_status < 300
        and unauth_body is not None
        and (
            (leaked_canaries and unauth_canaries == leaked_canaries)
            or (not canaries and unauth_body.strip() == attacker_body.strip())
        )
    ):
        return {
            "verdict": "false_positive_public_resource",
            "is_vulnerable": False,
            "reason": (
                "Unauthenticated baseline received the same 2xx content/canaries; "
                "resource appears public by design rather than broken access control."
            ),
            "leaked_canaries": leaked_canaries,
        }

    if leaked_canaries:
        return {
            "verdict": "vulnerable_bola_idor",
            "is_vulnerable": True,
            "reason": (
                f"Attacker received HTTP {attacker_status} containing owner-specific "
                f"canary data: {leaked_canaries}"
            ),
            "leaked_canaries": leaked_canaries,
        }

    if canaries:
        return {
            "verdict": "enforced_no_canary_leak",
            "is_vulnerable": False,
            "reason": (
                f"Attacker received HTTP {attacker_status}, but none of the owner's "
                "canary identifiers appeared in the response."
            ),
            "leaked_canaries": [],
        }

    if (
        200 <= owner_status < 300
        and owner_body.strip()
        and owner_body.strip() == attacker_body.strip()
    ):
        return {
            "verdict": "suspect_identical_body_needs_canary",
            "is_vulnerable": False,
            "reason": (
                "Attacker and owner received identical 2xx bodies, but no owner_canaries "
                "were supplied to prove the data is private to the owner."
            ),
            "leaked_canaries": [],
        }
    return None


def analyze_differential_responses(
    *,
    owner_status: int,
    owner_body: str,
    attacker_status: int,
    attacker_body: str,
    unauth_status: int | None = None,
    unauth_body: str | None = None,
    owner_canaries: list[str] | None = None,
) -> dict[str, Any]:
    """Deterministically classify a cross-principal authorization probe.

    Distinguishes genuine BOLA/IDOR data exposure from:
    1. Enforced authorization (401/403/404 or missing owner data).
    2. Silent filtering false positives (200 OK with empty array/null).
    3. Public resource false positives (unauthenticated request receives same data).
    """
    canaries = [c.strip() for c in (owner_canaries or []) if c and c.strip()]
    leaked_canaries = [c for c in canaries if c in (attacker_body or "")]
    unauth_canaries = [c for c in canaries if unauth_body is not None and c in (unauth_body or "")]

    if attacker_status in {401, 403, 404}:
        return {
            "verdict": "enforced",
            "is_vulnerable": False,
            "reason": f"Cross-principal request was rejected with HTTP {attacker_status}.",
            "leaked_canaries": [],
        }

    if 200 <= attacker_status < 300:
        verdict = _classify_2xx_probe(
            owner_status=owner_status,
            owner_body=owner_body,
            attacker_status=attacker_status,
            attacker_body=attacker_body,
            unauth_status=unauth_status,
            unauth_body=unauth_body,
            canaries=canaries,
            leaked_canaries=leaked_canaries,
            unauth_canaries=unauth_canaries,
        )
        if verdict is not None:
            return verdict

    return {
        "verdict": "inconclusive",
        "is_vulnerable": False,
        "reason": (
            f"Owner HTTP {owner_status} ({len(owner_body or '')}B) vs "
            f"Attacker HTTP {attacker_status} ({len(attacker_body or '')}B)."
        ),
        "leaked_canaries": leaked_canaries,
    }


@function_tool(strict_mode=False)
def register_principal(
    name: str,
    role: str,
    tenant_id: str | None = None,
    auth_headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    owned_canaries: list[str] | None = None,
    notes: str | None = None,
) -> str:
    """Register or update an authenticated security principal for cross-account testing.

    Args:
        name: Unique handle for the principal (e.g. ``user_a``, ``user_b``, ``admin``).
        role: Privilege level or role of the account (e.g. ``member``, ``admin``).
        tenant_id: Optional organization or tenant identifier this principal belongs to.
        auth_headers: Optional HTTP auth headers map (e.g. ``{"Authorization": "Bearer ..."}``).
        cookies: Optional HTTP session cookies map (e.g. ``{"sessionid": "..."}``).
        owned_canaries: Optional list of private object IDs or canary strings
            owned exclusively by this principal.
        notes: Optional notes on how the session was obtained or its scope constraints.
    """
    key = (name or "").strip().lower()
    role_clean = (role or "").strip()
    if not key or not role_clean:
        return json.dumps({"success": False, "error": "name and role are required"})

    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    record: dict[str, Any] = {
        "name": key,
        "role": role_clean,
        "tenant_id": (tenant_id or "").strip() or None,
        "auth_headers": {str(k): str(v) for k, v in (auth_headers or {}).items()},
        "cookies": {str(k): str(v) for k, v in (cookies or {}).items()},
        "owned_canaries": [str(c).strip() for c in (owned_canaries or []) if str(c).strip()],
        "notes": (notes or "").strip() or None,
        "updated_at": now,
    }
    with _principals_lock:
        _principals_storage[key] = record
        _persist_locked()
    return json.dumps({"success": True, "principal": record})


@function_tool
def list_principals() -> str:
    """List all registered security principals and their owned canary identifiers."""
    with _principals_lock:
        items = sorted(
            (dict(p) for p in _principals_storage.values()),
            key=lambda p: str(p.get("name") or ""),
        )
    return json.dumps({"success": True, "total_count": len(items), "principals": items})


@function_tool
def evaluate_differential_access(
    owner_principal: str,
    attacker_principal: str,
    owner_status: int,
    owner_body: str,
    attacker_status: int,
    attacker_body: str,
    unauth_status: int | None = None,
    unauth_body: str | None = None,
    extra_owner_canaries: list[str] | None = None,
) -> str:
    """Evaluate responses from owner, attacker, and unauthenticated probes for BOLA/IDOR.

    Args:
        owner_principal: Name of the resource-owning principal (e.g. ``user_b``).
        attacker_principal: Name of the cross-account principal attempting access (e.g. ``user_a``).
        owner_status: HTTP status code returned to the owner baseline request.
        owner_body: Response body returned to the owner baseline request.
        attacker_status: HTTP status code returned to the attacker probe request.
        attacker_body: Response body returned to the attacker probe request.
        unauth_status: Optional HTTP status code returned to an unauthenticated baseline request.
        unauth_body: Optional response body returned to an unauthenticated baseline request.
        extra_owner_canaries: Optional additional private strings/IDs belonging
            to the owner to check in the attacker response.
    """
    owner_rec = get_principal_record(owner_principal) or {}
    canaries = list(owner_rec.get("owned_canaries") or [])
    for item in extra_owner_canaries or []:
        if item and str(item).strip() and str(item).strip() not in canaries:
            canaries.append(str(item).strip())

    analysis = analyze_differential_responses(
        owner_status=int(owner_status),
        owner_body=owner_body or "",
        attacker_status=int(attacker_status),
        attacker_body=attacker_body or "",
        unauth_status=int(unauth_status) if unauth_status is not None else None,
        unauth_body=unauth_body,
        owner_canaries=canaries,
    )
    analysis["owner_principal"] = (owner_principal or "").strip().lower()
    analysis["attacker_principal"] = (attacker_principal or "").strip().lower()
    return json.dumps({"success": True, **analysis})


def _overlay_principal_headers(
    base_headers: dict[str, str],
    principal_rec: dict[str, Any] | None,
) -> dict[str, str]:
    """Build headers for a specific principal (or strip auth headers when ``None``)."""
    stripped = {
        k: v for k, v in base_headers.items() if k.strip().lower() not in _AUTH_HEADER_NAMES
    }
    if principal_rec is None:
        return stripped
    auth_headers = principal_rec.get("auth_headers") or {}
    if isinstance(auth_headers, dict):
        for k, v in auth_headers.items():
            stripped[str(k)] = str(v)
    cookies = principal_rec.get("cookies") or {}
    if isinstance(cookies, dict) and cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        existing_cookie = stripped.get("Cookie")
        if existing_cookie:
            stripped["Cookie"] = f"{existing_cookie}; {cookie_str}"
        else:
            stripped["Cookie"] = cookie_str
    return stripped


@function_tool
async def replay_across_principals(
    ctx: RunContextWrapper,
    request_id: str,
    owner_principal: str,
    attacker_principal: str,
    include_unauth: bool = True,
    extra_owner_canaries: list[str] | None = None,
) -> str:
    """Actively replay a captured Caido HTTP request across owner, attacker, and unauth sessions.

    Fetches ``request_id`` from Caido, replaces authentication headers/cookies with
    those registered for ``owner_principal``, ``attacker_principal``, and (optionally)
    an unauthenticated baseline, dispatches the replays via Caido, and runs deterministic
    BOLA/IDOR differential verification.

    Args:
        request_id: Caido request ID (from ``list_requests``) to replay across principals.
        owner_principal: Registered name of the resource owner (e.g. ``user_b``).
        attacker_principal: Registered name of the cross-account tester (e.g. ``user_a``).
        include_unauth: Whether to also send an unauthenticated replay (auth headers stripped)
            to rule out public endpoints. Default ``True``.
        extra_owner_canaries: Optional additional private strings/IDs belonging to the
            owner to check for leakage in the attacker response.
    """
    owner_rec = get_principal_record(owner_principal)
    attacker_rec = get_principal_record(attacker_principal)
    if owner_rec is None:
        return json.dumps(
            {
                "success": False,
                "error": (
                    f"Owner principal '{owner_principal}' is not registered. "
                    "Call register_principal first."
                ),
            }
        )
    if attacker_rec is None:
        return json.dumps(
            {
                "success": False,
                "error": (
                    f"Attacker principal '{attacker_principal}' is not registered. "
                    "Call register_principal first."
                ),
            }
        )

    client = await _ctx_client(ctx)
    if client is None:
        return json.dumps({"success": False, "error": "Caido client not available in run context"})

    async def _run_replays(caido_client: Any) -> dict[str, Any] | None:
        orig = await caido_api.get_request_with_client(caido_client, request_id, part="request")
        if orig is None or orig.request.raw is None:
            return None
        raw_str = orig.request.raw.decode("utf-8", errors="replace")
        components = caido_api.parse_raw_request(raw_str)
        full_url = caido_api.full_url_from_components(orig.request, components, {})

        async def _send_for(rec: dict[str, Any] | None) -> dict[str, Any]:
            hdrs = _overlay_principal_headers(components["headers"], rec)
            conn, raw_bytes = caido_api.build_raw_request(
                method=components["method"],
                url=full_url,
                headers=hdrs,
                body=components["body"],
            )
            replay_res = await caido_api.replay_send_raw(
                caido_client, raw=raw_bytes, connection=conn
            )
            parsed_resp = caido_api.parse_raw_response(replay_res.get("response_raw")) or {}
            return {
                "request_id": replay_res.get("request_id"),
                "session_id": replay_res.get("session_id"),
                "status_code": int(parsed_resp.get("status_code") or 0),
                "body": str(parsed_resp.get("body") or ""),
                "length": int(parsed_resp.get("length") or 0),
            }

        owner_probe = await _send_for(owner_rec)
        attacker_probe = await _send_for(attacker_rec)
        unauth_probe = await _send_for(None) if include_unauth else None
        return {
            "owner": owner_probe,
            "attacker": attacker_probe,
            "unauth": unauth_probe,
        }

    try:
        probes = await _caido_call(client, _run_replays)
    except Exception as exc:  # noqa: BLE001
        return json.dumps({"success": False, "error": f"replay_across_principals failed: {exc}"})

    if probes is None:
        return json.dumps({"success": False, "error": f"Request {request_id} not found in Caido"})

    canaries = list(owner_rec.get("owned_canaries") or [])
    for item in extra_owner_canaries or []:
        if item and str(item).strip() and str(item).strip() not in canaries:
            canaries.append(str(item).strip())

    unauth_data = probes["unauth"]
    analysis = analyze_differential_responses(
        owner_status=probes["owner"]["status_code"],
        owner_body=probes["owner"]["body"],
        attacker_status=probes["attacker"]["status_code"],
        attacker_body=probes["attacker"]["body"],
        unauth_status=unauth_data["status_code"] if unauth_data else None,
        unauth_body=unauth_data["body"] if unauth_data else None,
        owner_canaries=canaries,
    )
    exchange_ids = [
        rid
        for rid in (
            probes["owner"].get("request_id"),
            probes["attacker"].get("request_id"),
            unauth_data.get("request_id") if unauth_data else None,
        )
        if rid
    ]
    return json.dumps(
        {
            "success": True,
            "source_request_id": request_id,
            "owner_principal": owner_rec["name"],
            "attacker_principal": attacker_rec["name"],
            "http_exchange_ids": exchange_ids,
            "probes": {
                "owner": {
                    "request_id": probes["owner"].get("request_id"),
                    "status_code": probes["owner"]["status_code"],
                    "length": probes["owner"]["length"],
                },
                "attacker": {
                    "request_id": probes["attacker"].get("request_id"),
                    "status_code": probes["attacker"]["status_code"],
                    "length": probes["attacker"]["length"],
                },
                **(
                    {
                        "unauth": {
                            "request_id": unauth_data.get("request_id"),
                            "status_code": unauth_data["status_code"],
                            "length": unauth_data["length"],
                        }
                    }
                    if unauth_data
                    else {}
                ),
            },
            **analysis,
        },
        ensure_ascii=False,
        default=str,
    )
