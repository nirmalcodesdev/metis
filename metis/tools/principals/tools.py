"""Principal session registry and differential authorization verification tools.

Enables cross-agent sharing of authenticated sessions (``user_a``, ``user_b``,
``admin``) and deterministic evaluation of horizontal/vertical access control
(IDOR/BOLA) probes while filtering out public-endpoint and empty-collection
false positives.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from agents import function_tool


_principals_storage: dict[str, dict[str, Any]] = {}


def clear_principals() -> None:
    """Clear all registered principals."""
    _principals_storage.clear()


def get_principal_record(name: str) -> dict[str, Any] | None:
    """Return a copy of a registered principal by name."""
    rec = _principals_storage.get((name or "").strip().lower())
    return dict(rec) if rec is not None else None


def get_principals_snapshot() -> dict[str, dict[str, Any]]:
    """Return a snapshot of all registered principals."""
    return {k: dict(v) for k, v in _principals_storage.items()}


def restore_principals_snapshot(snapshot: dict[str, dict[str, Any]] | None) -> None:
    """Restore principals from a persisted snapshot."""
    _principals_storage.clear()
    if snapshot and isinstance(snapshot, dict):
        for k, v in snapshot.items():
            if isinstance(v, dict):
                _principals_storage[str(k).lower()] = dict(v)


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
    owned_canaries: list[str] | None = None,
    notes: str | None = None,
) -> str:
    """Register or update an authenticated security principal for cross-account testing.

    Args:
        name: Unique handle for the principal (e.g. ``user_a``, ``user_b``, ``admin``).
        role: Privilege level or role of the account (e.g. ``member``, ``admin``).
        tenant_id: Optional organization or tenant identifier this principal belongs to.
        auth_headers: Optional HTTP authentication headers map.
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
        "owned_canaries": [str(c).strip() for c in (owned_canaries or []) if str(c).strip()],
        "notes": (notes or "").strip() or None,
        "updated_at": now,
    }
    _principals_storage[key] = record
    return json.dumps({"success": True, "principal": record})


@function_tool
def list_principals() -> str:
    """List all registered security principals and their owned canary identifiers."""
    items = sorted(_principals_storage.values(), key=lambda p: str(p.get("name") or ""))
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
