"""Principal session registry, origin-scoped vault, TOTP generator, and BOLA/IDOR verification.

Enables cross-agent sharing of authenticated sessions (``user_a``, ``user_b``,
``admin``) across multiple origins/subdomains, RFC 6238 TOTP code generation for
2FA logins, active Caido replay across registered principals, and deterministic
evaluation of horizontal/vertical access control (IDOR/BOLA/BFLA) probes while
filtering out public-endpoint and empty-collection false positives.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import re
import struct
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from agents import RunContextWrapper, function_tool

from metis.tools.principals.erg import (
    clear_erg,
    hydrate_erg_from_disk,
    register_canary_callback,
    substitute_omni_zone_ids,
)
from metis.tools.proxy import caido_api
from metis.tools.proxy.tools import _call as _caido_call
from metis.tools.proxy.tools import _ctx_client


logger = logging.getLogger(__name__)

_principals_storage: dict[str, dict[str, Any]] = {}
_principals_lock = threading.RLock()
_principals_path: Path | None = None
_reauth_locks: dict[str, asyncio.Lock] = {}
_reauth_locks_mutex = threading.Lock()


def get_principal_reauth_lock(principal_name: str) -> asyncio.Lock:
    """Return an asyncio.Lock dedicated to serializing re-authentication for the given principal.

    Prevents race conditions, duplicate OTP requests, or rate-limit lockouts when concurrent
    subagents detect an expired session (401/403) at the same moment.
    """
    key = (principal_name or "").strip().lower()
    with _reauth_locks_mutex:
        lock = _reauth_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            _reauth_locks[key] = lock
        return lock


def clear_principal_reauth_locks() -> None:
    """Reset all principal reauth locks (e.g. on test cleanup or run teardown)."""
    with _reauth_locks_mutex:
        _reauth_locks.clear()


def _add_principal_canary(p_name: str, canary: str) -> None:
    with _principals_lock:
        prec = _principals_storage.get(p_name.strip().lower())
        if prec is not None:
            canaries = list(prec.get("owned_canaries") or [])
            if canary not in canaries:
                canaries.append(canary)
                prec["owned_canaries"] = canaries


register_canary_callback(_add_principal_canary)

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

_TOTP_ALGORITHMS: dict[str, Any] = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


def clear_principals() -> None:
    """Clear all registered principals."""
    with _principals_lock:
        _principals_storage.clear()
    clear_erg()
    clear_principal_reauth_locks()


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
    hydrate_erg_from_disk(state_dir)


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


def normalize_origin_host(origin_or_url: str | None) -> str | None:
    """Normalize a URL or hostname into a lowercase host key (e.g. ``sub.example.com``)."""
    raw = (origin_or_url or "").strip().lower()
    if not raw:
        return None
    if "://" in raw:
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").strip().lstrip(".")
        return host or None
    host = raw.split("/", 1)[0].split("?", 1)[0].strip().lstrip(".")
    if ":" in host and not host.startswith("["):
        host = host.split(":", 1)[0].strip()
    return host or None


def resolve_session_for_origin(
    principal_rec: dict[str, Any] | None,
    target_origin_or_url: str | None = None,
) -> dict[str, Any]:
    """Resolve the best-matching ``auth_headers`` and ``cookies`` for a target origin or URL.

    Resolution order:
    1. Exact hostname match in ``sessions_by_origin`` (e.g. ``sub.example.com``).
    2. Most specific parent domain match in ``sessions_by_origin`` (e.g. ``example.com``).
    3. Fallback to top-level default ``auth_headers`` and ``cookies``.
    """
    if not principal_rec:
        return {"auth_headers": {}, "cookies": {}, "matched_origin": None}

    default_headers = dict(principal_rec.get("auth_headers") or {})
    default_cookies = dict(principal_rec.get("cookies") or {})
    target_host = normalize_origin_host(target_origin_or_url)
    sessions_by_origin = principal_rec.get("sessions_by_origin")
    if not target_host or not isinstance(sessions_by_origin, dict) or not sessions_by_origin:
        return {
            "auth_headers": default_headers,
            "cookies": default_cookies,
            "matched_origin": None,
        }

    exact = sessions_by_origin.get(target_host)
    if isinstance(exact, dict):
        return {
            "auth_headers": dict(exact.get("auth_headers") or {}),
            "cookies": dict(exact.get("cookies") or {}),
            "matched_origin": target_host,
        }

    parent_matches = [
        origin_key
        for origin_key, entry in sessions_by_origin.items()
        if isinstance(origin_key, str)
        and isinstance(entry, dict)
        and target_host.endswith(f".{origin_key}")
    ]
    if parent_matches:
        best_parent = max(parent_matches, key=len)
        entry = sessions_by_origin[best_parent]
        return {
            "auth_headers": dict(entry.get("auth_headers") or {}),
            "cookies": dict(entry.get("cookies") or {}),
            "matched_origin": best_parent,
        }

    return {
        "auth_headers": default_headers,
        "cookies": default_cookies,
        "matched_origin": None,
    }


def _parse_totp_input(
    secret_or_uri: str,
    *,
    default_digits: int = 6,
    default_period: int = 30,
    default_algorithm: str = "SHA1",
) -> tuple[bytes, int, int, str]:
    """Extract ``(key_bytes, digits, period, algorithm)`` from Base32 or ``otpauth://`` URI."""
    raw = (secret_or_uri or "").strip()
    if not raw:
        msg = "TOTP secret or otpauth:// URI must not be empty"
        raise ValueError(msg)

    digits = int(default_digits)
    period = int(default_period)
    algorithm = default_algorithm.strip().upper()
    secret_str = raw

    if raw.lower().startswith("otpauth://"):
        parsed = urlsplit(raw)
        qs = parse_qs(parsed.query)
        secret_vals = qs.get("secret") or []
        if not secret_vals or not secret_vals[0].strip():
            msg = "otpauth:// URI is missing required 'secret' query parameter"
            raise ValueError(msg)
        secret_str = secret_vals[0].strip()
        if "digits" in qs and qs["digits"][0].strip():
            digits = int(qs["digits"][0].strip())
        if "period" in qs and qs["period"][0].strip():
            period = int(qs["period"][0].strip())
        if "algorithm" in qs and qs["algorithm"][0].strip():
            algorithm = qs["algorithm"][0].strip().upper()

    if algorithm not in _TOTP_ALGORITHMS:
        allowed = sorted(_TOTP_ALGORITHMS)
        msg = f"Unsupported TOTP algorithm '{algorithm}'; expected one of {allowed}"
        raise ValueError(msg)
    if digits < 6 or digits > 10:
        msg = f"Invalid TOTP digits={digits}; must be between 6 and 10"
        raise ValueError(msg)
    if period <= 0:
        msg = f"Invalid TOTP period={period}; must be positive"
        raise ValueError(msg)

    cleaned = re.sub(r"[\s\-]+", "", secret_str).upper().rstrip("=")
    if not cleaned:
        msg = "TOTP Base32 secret is empty after normalization"
        raise ValueError(msg)
    padding = (-len(cleaned)) % 8
    padded = cleaned + ("=" * padding)
    try:
        key_bytes = base64.b32decode(padded, casefold=True)
    except Exception as exc:
        msg = f"Invalid Base32 TOTP secret: {exc}"
        raise ValueError(msg) from exc

    return key_bytes, digits, period, algorithm


def _hotp_code(key_bytes: bytes, counter: int, digits: int, digest_mod: Any) -> str:
    msg = struct.pack(">Q", int(counter))
    digest = hmac.new(key_bytes, msg, digest_mod).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10**digits)).zfill(digits)


def compute_totp(
    secret_or_uri: str,
    *,
    timestamp: int | None = None,
    digits: int = 6,
    period: int = 30,
    algorithm: str = "SHA1",
) -> dict[str, Any]:
    """Compute RFC 6238 TOTP code for the current and next time steps."""
    key_bytes, resolved_digits, resolved_period, resolved_algo = _parse_totp_input(
        secret_or_uri,
        default_digits=digits,
        default_period=period,
        default_algorithm=algorithm,
    )
    digest_mod = _TOTP_ALGORITHMS[resolved_algo]
    now_ts = int(time.time()) if timestamp is None else int(timestamp)
    counter = now_ts // resolved_period
    seconds_remaining = resolved_period - (now_ts % resolved_period)
    code = _hotp_code(key_bytes, counter, resolved_digits, digest_mod)
    next_code = _hotp_code(key_bytes, counter + 1, resolved_digits, digest_mod)
    return {
        "code": code,
        "next_code": next_code,
        "seconds_remaining": seconds_remaining,
        "period": resolved_period,
        "digits": resolved_digits,
        "algorithm": resolved_algo,
        "timestamp": now_ts,
    }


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


def count_authenticated_principals(origin: str | None = None) -> int:
    """Return the number of principals with active authentication credentials or sessions."""
    origin_host = normalize_origin_host(origin)
    count = 0
    with _principals_lock:
        for rec in _principals_storage.values():
            headers = rec.get("auth_headers") or {}
            cookies = rec.get("cookies") or {}
            origins = rec.get("sessions_by_origin") or {}
            username = str(rec.get("username") or "").strip()
            password = str(rec.get("password") or "").strip()

            has_direct_creds = bool(headers or cookies or (username and password))
            if origin_host:
                has_origin_creds = origin_host in origins and bool(
                    origins[origin_host].get("auth_headers") or origins[origin_host].get("cookies")
                )
                if has_origin_creds or has_direct_creds:
                    count += 1
            elif has_direct_creds or bool(origins):
                count += 1
    return count


def has_authenticated_principals(min_count: int = 1, origin: str | None = None) -> bool:
    """Return True if at least min_count authenticated principals exist."""
    return count_authenticated_principals(origin=origin) >= min_count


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
            or (
                unauth_body.strip() == attacker_body.strip()
                and (not canaries or owner_body.strip() == attacker_body.strip())
            )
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
        res = {
            "verdict": "enforced",
            "is_vulnerable": False,
            "reason": f"Cross-principal request was rejected with HTTP {attacker_status}.",
            "leaked_canaries": [],
        }
        if attacker_status == 403:
            res["bypass_advisory"] = (
                "403 Forbidden confirms resource exists behind an access control gate. "
                "Invoke test_403_bypass to test path normalization desync and reverse proxy "
                "trust headers before declaring the endpoint soundly enforced."
            )
        return res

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

    inc_res = {
        "verdict": "inconclusive",
        "is_vulnerable": False,
        "reason": (
            f"Owner HTTP {owner_status} ({len(owner_body or '')}B) vs "
            f"Attacker HTTP {attacker_status} ({len(attacker_body or '')}B)."
        ),
        "leaked_canaries": leaked_canaries,
    }
    if attacker_status in (400, 422, 415):
        inc_res["bypass_advisory"] = (
            f"HTTP {attacker_status} indicates parser/schema rejection. "
            "Invoke adapt_400_request to parse error diagnostics and auto-repair "
            "the request to reach application logic."
        )
    return inc_res


def _merge_canaries(
    existing_canaries: list[str],
    incoming_canaries: list[str] | None,
) -> list[str]:
    merged = [str(c).strip() for c in existing_canaries if str(c).strip()]
    for item in incoming_canaries or []:
        val = str(item).strip()
        if val and val not in merged:
            merged.append(val)
    return merged


def _merge_sessions_and_defaults(
    existing: dict[str, Any],
    *,
    origin_host: str | None,
    auth_headers: dict[str, str] | None,
    cookies: dict[str, str] | None,
    now: str,
) -> tuple[dict[str, str], dict[str, str], dict[str, dict[str, Any]]]:
    clean_headers = {str(k): str(v) for k, v in (auth_headers or {}).items()}
    clean_cookies = {str(k): str(v) for k, v in (cookies or {}).items()}
    prev_headers = dict(existing.get("auth_headers") or {})
    prev_cookies = dict(existing.get("cookies") or {})
    sessions_by_origin: dict[str, dict[str, Any]] = {
        str(k): dict(v)
        for k, v in (existing.get("sessions_by_origin") or {}).items()
        if isinstance(v, dict)
    }

    if origin_host:
        prev_origin = dict(sessions_by_origin.get(origin_host) or {})
        origin_headers = (
            clean_headers
            if auth_headers is not None
            else dict(prev_origin.get("auth_headers") or {})
        )
        origin_cookies = (
            clean_cookies if cookies is not None else dict(prev_origin.get("cookies") or {})
        )
        sessions_by_origin[origin_host] = {
            "origin": origin_host,
            "auth_headers": origin_headers,
            "cookies": origin_cookies,
            "updated_at": now,
        }
        top_headers = prev_headers or origin_headers
        top_cookies = prev_cookies or origin_cookies
    else:
        top_headers = clean_headers if auth_headers is not None else prev_headers
        top_cookies = clean_cookies if cookies is not None else prev_cookies

    return top_headers, top_cookies, sessions_by_origin


def add_principal(
    name: str,
    role: str | None = None,
    tenant_id: str | None = None,
    csrf_token: str | None = None,
    origin: str | None = None,
    auth_headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    username: str | None = None,
    password: str | None = None,
    totp_secret: str | None = None,
    owned_canaries: list[str] | None = None,
    notes: str | None = None,
    is_protected: bool | None = None,
    is_disposable: bool = False,
    login_playbook: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Register or update an authenticated security principal (Python API)."""
    key = (name or "").strip().lower()
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    now_ts = time.time()
    origin_host = normalize_origin_host(origin)

    with _principals_lock:
        existing = _principals_storage.get(key) or {}
        role_clean = (role or "").strip() or str(existing.get("role") or "").strip()
        if not key or not role_clean:
            return {"success": False, "error": "name and role are required"}

        top_headers, top_cookies, sessions_by_origin = _merge_sessions_and_defaults(
            existing,
            origin_host=origin_host,
            auth_headers=auth_headers,
            cookies=cookies,
            now=now,
        )
        merged_canaries = _merge_canaries(
            list(existing.get("owned_canaries") or []),
            owned_canaries,
        )

        if is_disposable:
            final_protected = False
            final_disposable = True
        else:
            if is_protected is not None:
                final_protected = bool(is_protected)
            elif existing.get("is_protected") is not None:
                final_protected = bool(existing["is_protected"])
            else:
                final_protected = key in {"user_a", "user_b", "admin"}
            final_disposable = bool(existing.get("is_disposable", False))

        resolved_playbook = (
            dict(login_playbook)
            if login_playbook is not None
            else (
                dict(existing["login_playbook"])
                if isinstance(existing.get("login_playbook"), dict)
                else None
            )
        )

        record: dict[str, Any] = {
            "name": key,
            "role": role_clean,
            "tenant_id": (tenant_id or "").strip() or existing.get("tenant_id"),
            "csrf_token": (csrf_token or "").strip() or existing.get("csrf_token"),
            "username": (username or "").strip() or existing.get("username"),
            "password": password if password is not None else existing.get("password"),
            "totp_secret": (totp_secret or "").strip() or existing.get("totp_secret"),
            "auth_headers": top_headers,
            "cookies": top_cookies,
            "sessions_by_origin": sessions_by_origin,
            "owned_canaries": merged_canaries,
            "notes": (notes or "").strip() or existing.get("notes"),
            "is_protected": final_protected,
            "is_disposable": final_disposable,
            "login_playbook": resolved_playbook,
            "last_authenticated_ts": now_ts,
            "updated_at": now,
        }
        _principals_storage[key] = record
        _persist_locked()
    return {"success": True, "principal": record}


def remove_principal(name: str, force: bool = False) -> dict[str, Any]:
    """Remove a principal from storage (Python API)."""
    key = (name or "").strip().lower()
    with _principals_lock:
        if key not in _principals_storage:
            return {"success": False, "error": f"Principal '{name}' not found."}
        rec = _principals_storage[key]
        if rec.get("is_protected") and not force:
            return {
                "success": False,
                "error": (
                    f"Principal '{name}' is marked as protected (is_protected=True) because "
                    "other agents rely on it. Pass force=True if you really want to delete it."
                ),
            }
        deleted = _principals_storage.pop(key)
        _persist_locked()
    return {"success": True, "deleted_principal": deleted}


@function_tool(strict_mode=False)
def delete_principal(name: str, force: bool = False) -> str:
    """Safely remove a registered principal from the blackboard.

    Guards against accidental deletion of primary testing principals (``user_a``, ``user_b``,
    ``admin``). If a principal is marked ``is_protected=True``, deletion requires ``force=True``.

    Args:
        name: Principal handle to delete.
        force: Set True to bypass protection and force deletion of primary principals.
    """
    return json.dumps(remove_principal(name=name, force=force))


@function_tool(strict_mode=False)
def clone_principal(
    source_name: str,
    new_name: str,
    notes: str | None = None,
) -> str:
    """Clone an existing security principal to a new name for isolated or destructive testing.

    Creates an exact copy of the source principal's auth headers, cookies, credentials,
    and origin sessions under a new principal handle (e.g. ``source_name="user_a"``,
    ``new_name="user_a_logout_probe"``). The cloned principal is marked as disposable
    (``is_disposable=True``, ``is_protected=False``) so tests targeting logout, session
    invalidation, or token destruction do not mutate or invalidate the primary protected
    principal used by other concurrent subagents.

    Args:
        source_name: Existing principal handle to clone (e.g. ``user_a``).
        new_name: New principal handle for testing (e.g. ``user_a_logout_probe``).
        notes: Optional explanation of the clone's purpose.
    """
    s_key = (source_name or "").strip().lower()
    n_key = (new_name or "").strip().lower()
    if not s_key or not n_key:
        return json.dumps({"success": False, "error": "source_name and new_name are required"})
    if s_key == n_key:
        return json.dumps({
            "success": False,
            "error": "source_name and new_name cannot be identical",
        })

    with _principals_lock:
        source_rec = _principals_storage.get(s_key)
        if not source_rec:
            return json.dumps({
                "success": False,
                "error": f"Source principal '{source_name}' does not exist in vault.",
            })

        clone_notes = (
            notes.strip()
            if notes and notes.strip()
            else f"Disposable clone of '{source_name}' for isolated testing"
        )
        playbook_copy = (
            dict(source_rec["login_playbook"])
            if isinstance(source_rec.get("login_playbook"), dict)
            else None
        )
        res = add_principal(
            name=n_key,
            role=source_rec.get("role"),
            tenant_id=source_rec.get("tenant_id"),
            csrf_token=source_rec.get("csrf_token"),
            origin=None,
            auth_headers=dict(source_rec.get("auth_headers") or {}),
            cookies=dict(source_rec.get("cookies") or {}),
            username=source_rec.get("username"),
            password=source_rec.get("password"),
            totp_secret=source_rec.get("totp_secret"),
            owned_canaries=list(source_rec.get("owned_canaries") or []),
            notes=clone_notes,
            is_protected=False,
            is_disposable=True,
            login_playbook=playbook_copy,
        )
        if res.get("success") and res.get("principal"):
            res["principal"]["sessions_by_origin"] = {
                k: dict(v) for k, v in (source_rec.get("sessions_by_origin") or {}).items()
            }
            _persist_locked()

    return json.dumps({
        "success": True,
        "cloned_from": s_key,
        "new_principal": n_key,
        "is_disposable": True,
        "is_protected": False,
    })


@function_tool(strict_mode=False)
def get_isolated_browser_profile(
    agent_name: str = "auth_specialist",
    purpose: str = "authentication",
) -> str:
    """Return recommended agent-browser command-line flags for an isolated browser profile.

    Ensures subagents (especially Authentication Specialists) run with a completely
    isolated browser session and storage profile so logins, signups, cookie changes,
    and logout tests do NOT disturb the shared default browser session or other agents.

    Args:
        agent_name: Handle or role of the agent (e.g. "auth_specialist", "user_b_tester").
        purpose: Reason for isolation (e.g. "authentication", "destructive_testing").
    """
    clean_agent = re.sub(r"[^a-zA-Z0-9_\-]", "_", agent_name.strip().lower()) or "auth_specialist"
    clean_purpose = re.sub(r"[^a-zA-Z0-9_\-]", "_", purpose.strip().lower()) or "auth"
    session_name = f"{clean_agent}-{clean_purpose}"
    profile_dir = f"/workspace/.metis_browser_profiles/{session_name}"
    cmd_example = f"agent-browser --session {session_name} --profile {profile_dir}"
    return json.dumps({
        "success": True,
        "session_name": session_name,
        "profile": profile_dir,
        "user_data_dir": profile_dir,
        "recommended_command_prefix": cmd_example,
        "usage_guidance": (
            f"Invoke all browser commands with `{cmd_example} ...`. "
            "This ensures cookies and storage remain completely isolated from other agents."
        ),
    })


@function_tool(strict_mode=False)
def register_principal(
    name: str,
    role: str | None = None,
    tenant_id: str | None = None,
    csrf_token: str | None = None,
    origin: str | None = None,
    auth_headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    username: str | None = None,
    password: str | None = None,
    totp_secret: str | None = None,
    owned_canaries: list[str] | None = None,
    notes: str | None = None,
    is_protected: bool | None = None,
    is_disposable: bool = False,
    login_playbook: dict[str, Any] | None = None,
) -> str:
    """Register or update an authenticated security principal for cross-account and subdomain tests.

    Supports storing reusable login credentials (``username``, ``password``,
    ``totp_secret``), origin-scoped sessions (``origin="https://sub.example.com"``),
    protection flags (``is_protected``, ``is_disposable``), and deterministic
    Auth Playbooks (``login_playbook``) so subagents can re-authenticate in 1 turn.

    Args:
        name: Unique handle for the principal (e.g. ``user_a``, ``user_b``, ``admin``).
        role: Privilege level or role of the account (e.g. ``member``, ``admin``).
            Optional when updating an already-registered principal.
        tenant_id: Optional organization or tenant identifier this principal belongs to.
        csrf_token: Optional anti-CSRF token to substitute during state-changing replays.
        origin: Optional hostname or URL (e.g. ``https://sub.example.com``) to scope
            ``auth_headers`` and ``cookies`` to a specific domain/subdomain.
        auth_headers: Optional HTTP auth headers map (e.g. ``{"Authorization": "Bearer ..."}``).
        cookies: Optional HTTP session cookies map (e.g. ``{"sessionid": "..."}``).
        username: Optional login username or email for automated subdomain re-authentication.
        password: Optional login password for automated subdomain re-authentication.
        totp_secret: Optional Base32 TOTP secret or ``otpauth://`` URI for 2FA code generation.
        owned_canaries: Optional list of private object IDs or canary strings
            owned exclusively by this principal.
        notes: Optional notes on how the session was obtained or its scope constraints.
        is_protected: Optional boolean flag marking this as a protected primary test account
            (defaults True for ``user_a``, ``user_b``, ``admin``).
        is_disposable: Optional boolean flag marking this account as ephemeral/disposable for
            destructive logout or invalidation testing.
        login_playbook: Optional dictionary defining the proven login recipe (login_url, method,
            headers, body_template, csrf_header, token_path).
    """
    return json.dumps(
        add_principal(
            name=name,
            role=role,
            tenant_id=tenant_id,
            csrf_token=csrf_token,
            origin=origin,
            auth_headers=auth_headers,
            cookies=cookies,
            username=username,
            password=password,
            totp_secret=totp_secret,
            owned_canaries=owned_canaries,
            notes=notes,
            is_protected=is_protected,
            is_disposable=is_disposable,
            login_playbook=login_playbook,
        )
    )


@function_tool(strict_mode=False)
def list_principals(origin: str | None = None) -> str:
    """List all registered security principals, origin sessions, and owned canary identifiers.

    Args:
        origin: Optional target hostname or URL (e.g. ``https://sub.example.com``) to check
            whether each principal has a matching origin/subdomain session.
    """
    target_host = normalize_origin_host(origin)
    with _principals_lock:
        raw_items = sorted(
            (dict(p) for p in _principals_storage.values()),
            key=lambda p: str(p.get("name") or ""),
        )

    items: list[dict[str, Any]] = []
    for item in raw_items:
        entry = dict(item)
        entry["has_totp_secret"] = bool(entry.get("totp_secret"))
        entry["has_login_playbook"] = bool(entry.get("login_playbook"))
        entry["registered_origins"] = sorted((entry.get("sessions_by_origin") or {}).keys())
        entry["is_protected"] = bool(entry.get("is_protected", False))
        entry["is_disposable"] = bool(entry.get("is_disposable", False))
        if target_host:
            resolved = resolve_session_for_origin(entry, target_host)
            entry["matched_origin"] = resolved["matched_origin"]
            entry["has_origin_session"] = resolved["matched_origin"] is not None
        items.append(entry)

    return json.dumps(
        {
            "success": True,
            "queried_origin": target_host,
            "total_count": len(items),
            "principals": items,
        }
    )


def _parse_set_cookies(set_cookies: list[str]) -> dict[str, str]:
    """Parse a list of raw Set-Cookie header values into a key-value dictionary."""
    cookies: dict[str, str] = {}
    for sc in set_cookies:
        first_part = str(sc).split(";", 1)[0].strip()
        if "=" in first_part:
            k, v = first_part.split("=", 1)
            k_clean = k.strip()
            if k_clean:
                cookies[k_clean] = v.strip()
    return cookies


def _lookup_path(data: dict[str, Any], path: str) -> str | None:
    curr: Any = data
    for part in path.split("."):
        if not isinstance(curr, dict):
            return None
        curr = curr.get(part)
    return curr.strip() if isinstance(curr, str) and curr.strip() else None


def _lookup_default_token(data: dict[str, Any]) -> str | None:
    keys = ("access_token", "token", "jwt", "id_token", "authToken", "accessToken")
    sources = [data]
    if isinstance(data.get("data"), dict):
        sources.append(data["data"])
    for src in sources:
        for k in keys:
            v = src.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
    return None


def _extract_tokens_from_body(
    body: str,
    token_path: str | None = None,
) -> tuple[dict[str, str], str | None]:
    """Extract Authorization header and bearer token from response body if present."""
    if not body or not body.strip().startswith("{"):
        return {}, None
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return {}, None
    if not isinstance(data, dict):
        return {}, None

    token_val = _lookup_path(data, token_path) if token_path else None
    if not token_val:
        token_val = _lookup_default_token(data)

    auth_headers = {"Authorization": f"Bearer {token_val}"} if token_val else {}
    return auth_headers, token_val


@function_tool(strict_mode=False)
def record_login_playbook(
    principal_name: str | None = None,
    name: str | None = None,
    login_url: str = "",
    method: str = "POST",
    headers: dict[str, str] | None = None,
    body_template: str | dict[str, Any] | None = None,
    csrf_header: str | None = None,
    token_path: str | None = None,
    cookie_names: list[str] | None = None,
    notes: str | None = None,
) -> str:
    """Record a proven, deterministic login format (Auth Playbook) for a principal.

    Allows the Dedicated Auth Agent to record the exact recipe for authenticating the principal.
    Subsequent subagents that encounter an expired session (401/403) can call
    `reauthenticate_principal` to replay this exact recipe in 1 turn without burning any
    tokens on DOM exploration or login reverse-engineering.

    Args:
        principal_name: Handle of the principal (e.g. ``user_a``, ``user_b``).
        name: Alias for principal_name.
        login_url: Full URL of the login endpoint.
        method: HTTP method (POST, PUT, etc.). Defaults to POST.
        headers: Optional dictionary of headers required by the login endpoint.
        body_template: String or dict containing the payload schema with optional `{username}`,
            `{password}`, or `{totp}` placeholders.
        csrf_header: Optional name of the anti-CSRF header (e.g. `X-CSRF-Token`).
        token_path: Optional JSON path where the bearer token is returned (e.g. `access_token`).
        cookie_names: Optional list of expected session cookie names.
        notes: Optional operational notes.
    """
    key = (principal_name or name or "").strip().lower()
    clean_url = (login_url or "").strip()
    if not key or not clean_url:
        return json.dumps({
            "success": False,
            "error": "principal_name (or name) and login_url are required.",
        })

    with _principals_lock:
        rec = _principals_storage.get(key)
        if not rec:
            return json.dumps({
                "success": False,
                "error": (
                    f"Principal '{principal_name}' is not registered in vault. "
                    "Call register_principal first."
                ),
            })

        playbook: dict[str, Any] = {
            "login_url": clean_url,
            "method": (method or "POST").strip().upper(),
            "headers": dict(headers or {}),
            "body_template": body_template,
            "csrf_header": (csrf_header or "").strip() or None,
            "token_path": (token_path or "").strip() or None,
            "cookie_names": list(cookie_names or []),
            "notes": (notes or "").strip() or None,
            "recorded_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        }
        rec["login_playbook"] = playbook
        _persist_locked()

    return json.dumps({
        "success": True,
        "principal": key,
        "playbook": playbook,
        "message": (
            f"Login Playbook successfully recorded for '{key}'. "
            "Other subagents can now re-authenticate via reauthenticate_principal."
        ),
    }, indent=2)


def _build_reauth_payload(
    playbook: dict[str, Any],
    rec: dict[str, Any],
) -> tuple[str, dict[str, str]]:
    """Build request body and headers for login playbook replay."""
    hdrs = dict(playbook.get("headers") or {})
    username_val = str(rec.get("username") or "")
    password_val = str(rec.get("password") or "")
    totp_secret = str(rec.get("totp_secret") or "")

    totp_code = ""
    if totp_secret:
        try:
            totp_code = compute_totp(totp_secret)["code"]
        except Exception as exc:  # noqa: BLE001
            logger.debug("Failed to compute TOTP: %s", exc)

    raw_body_template = playbook.get("body_template")
    if isinstance(raw_body_template, dict):
        body_dict: dict[str, Any] = {}
        for bk, bv in raw_body_template.items():
            if isinstance(bv, str):
                body_dict[bk] = (
                    bv.replace("{username}", username_val)
                    .replace("{password}", password_val)
                    .replace("{totp}", totp_code)
                )
            else:
                body_dict[bk] = bv
        req_body = json.dumps(body_dict)
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(raw_body_template, str):
        req_body = (
            raw_body_template.replace("{username}", username_val)
            .replace("{password}", password_val)
            .replace("{totp}", totp_code)
        )
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
    else:
        req_body = ""

    csrf_header = playbook.get("csrf_header")
    csrf_val = rec.get("csrf_token")
    if csrf_header and csrf_val:
        hdrs[csrf_header] = csrf_val

    return req_body, hdrs


async def _execute_reauth_replay(
    ctx: RunContextWrapper,
    playbook: dict[str, Any],
    rec: dict[str, Any],
) -> tuple[int, list[str], str] | str:
    """Send reauth replay via Caido and parse response."""
    client = await _ctx_client(ctx)
    if client is None:
        return "Caido client not available in context to execute re-authentication."

    login_url = str(playbook["login_url"])
    method = str(playbook.get("method") or "POST").upper()
    req_body, hdrs = _build_reauth_payload(playbook, rec)

    try:
        conn, raw_req = caido_api.build_raw_request(
            method=method,
            url=login_url,
            headers=hdrs,
            body=req_body,
        )
        res = await caido_api.replay_send_raw(client, raw=raw_req, connection=conn)
    except Exception as exc:  # noqa: BLE001
        return f"Replay failed during re-authentication: {exc}"

    parsed = caido_api.parse_raw_response(res.get("response_raw")) or {}
    status = int(parsed.get("status_code") or 0)
    set_cookies = parsed.get("set_cookies") or []
    body_str = str(parsed.get("body") or "")
    return status, set_cookies, body_str


@function_tool(strict_mode=False)
async def reauthenticate_principal(
    ctx: RunContextWrapper,
    principal_name: str | None = None,
    name: str | None = None,
    origin: str | None = None,
    force_refresh: bool = False,
) -> str:
    """Re-authenticate an expired principal using the saved Login Playbook and concurrency lock.

    When any subagent hits an HTTP 401 Unauthorized, 403 Forbidden, or expired cookie,
    it calls this tool instead of trying to explore the login page.
    1. Acquires the principal's concurrency lock (serializing requests across parallel subagents).
    2. Checks if another concurrent subagent already refreshed the session within 15 seconds;
       if so, immediately returns the fresh session without making redundant login requests.
    3. Replays the saved `login_playbook` with stored credentials, computing live TOTP if needed.
    4. Extracts fresh session cookies and Authorization bearer tokens.
    5. Updates the principal in the Principal Vault and returns the active credentials.
    6. If no playbook exists or automatic replay fails, returns guidance to dispatch the Dedicated
       Auth Agent with its isolated browser profile.

    Args:
        principal_name: Principal handle to re-authenticate (e.g. `user_a`).
        name: Alias for principal_name.
        origin: Optional target origin or URL to update origin-scoped sessions.
        force_refresh: Whether to bypass the 15-second grace window and force re-login.
    """
    key = (principal_name or name or "").strip().lower()
    with _principals_lock:
        rec_snapshot = _principals_storage.get(key) if key else None
    if not key or not rec_snapshot:
        err = "principal_name is required" if not key else (
            f"Principal '{principal_name}' is not registered in vault."
        )
        return json.dumps({"success": False, "error": err})

    lock = get_principal_reauth_lock(key)
    async with lock:
        with _principals_lock:
            rec = dict(_principals_storage.get(key) or {})

        now_ts = time.time()
        last_ts = float(rec.get("last_authenticated_ts") or 0)
        # 15s concurrency grace window: if another agent just refreshed while we waited for lock
        if (
            not force_refresh
            and (now_ts - last_ts < 15.0)
            and (rec.get("cookies") or rec.get("auth_headers"))
        ):
            sec_ago = int(now_ts - last_ts)
            return json.dumps({
                "success": True,
                "principal": key,
                "already_refreshed": True,
                "message": (
                    f"Session for '{key}' was recently refreshed by a concurrent agent "
                    f"({sec_ago}s ago). Reusing active credentials without duplicate login."
                ),
                "auth_headers": rec.get("auth_headers") or {},
                "cookies": rec.get("cookies") or {},
            }, indent=2)

        playbook = rec.get("login_playbook")
        if not playbook or not isinstance(playbook, dict) or not playbook.get("login_url"):
            return json.dumps({
                "success": False,
                "requires_auth_agent": True,
                "error": (
                    f"No login_playbook recorded for principal '{key}'. "
                    "Dispatch Dedicated Auth Agent with its isolated browser profile to "
                    "perform login and call record_login_playbook with the proven recipe."
                ),
            }, indent=2)

        replay_result = await _execute_reauth_replay(ctx, playbook, rec)
        if isinstance(replay_result, str):
            return json.dumps({"success": False, "error": replay_result})

        status, set_cookies, body_str = replay_result
        if status >= 400 or status == 0:
            return json.dumps({
                "success": False,
                "status_code": status,
                "requires_auth_agent": True,
                "error": (
                    f"Login playbook replay for '{key}' returned HTTP {status}. "
                    "Credentials or CSRF token may have changed. Dispatch the Dedicated Auth Agent "
                    "to re-establish session via its isolated browser profile."
                ),
            }, indent=2)

        fresh_cookies = _parse_set_cookies(set_cookies)
        fresh_auth_headers, _ = _extract_tokens_from_body(body_str, playbook.get("token_path"))

        combined_cookies = dict(rec.get("cookies") or {})
        combined_cookies.update(fresh_cookies)
        combined_auth_headers = dict(rec.get("auth_headers") or {})
        combined_auth_headers.update(fresh_auth_headers)

        target_origin = origin or normalize_origin_host(str(playbook["login_url"]))
        add_principal(
            name=key,
            role=rec.get("role"),
            origin=target_origin,
            auth_headers=combined_auth_headers,
            cookies=combined_cookies,
            notes=(
                f"Re-authenticated autonomously via Login Playbook at "
                f"{datetime.now(UTC).strftime('%H:%M:%S UTC')}"
            ),
        )

        return json.dumps({
            "success": True,
            "principal": key,
            "refreshed": True,
            "status_code": status,
            "cookies": combined_cookies,
            "auth_headers": combined_auth_headers,
            "message": (
                f"Successfully re-authenticated '{key}' in 1 turn using saved Login Playbook."
            ),
        }, indent=2)


@function_tool(strict_mode=False)
def generate_totp_code(
    principal_name: str | None = None,
    totp_secret: str | None = None,
    timestamp: int | None = None,
) -> str:
    """Generate a live RFC 6238 TOTP 2FA code (and next-window code) for a principal or secret.

    Args:
        principal_name: Optional registered principal name whose stored ``totp_secret``
            should be used (e.g. ``user_a``).
        totp_secret: Optional raw Base32 TOTP secret or ``otpauth://totp/...`` URI.
            Overrides the stored principal secret when provided.
        timestamp: Optional Unix timestamp in seconds (defaults to current UTC time).
    """
    resolved_secret = (totp_secret or "").strip()
    principal_key = (principal_name or "").strip().lower()
    if not resolved_secret and principal_key:
        rec = get_principal_record(principal_key)
        if rec is None:
            return json.dumps(
                {
                    "success": False,
                    "error": (
                        f"Principal '{principal_name}' is not registered. "
                        "Provide totp_secret directly or call register_principal first."
                    ),
                }
            )
        resolved_secret = str(rec.get("totp_secret") or "").strip()
        if not resolved_secret:
            return json.dumps(
                {
                    "success": False,
                    "error": (
                        f"Principal '{principal_name}' does not have a stored totp_secret. "
                        "Pass totp_secret or register it via register_principal."
                    ),
                }
            )

    if not resolved_secret:
        return json.dumps(
            {
                "success": False,
                "error": "Provide either principal_name (with stored totp_secret) or totp_secret.",
            }
        )

    try:
        totp_info = compute_totp(resolved_secret, timestamp=timestamp)
    except ValueError as exc:
        return json.dumps({"success": False, "error": str(exc)})

    if principal_key and (totp_secret or "").strip():
        with _principals_lock:
            if principal_key in _principals_storage:
                _principals_storage[principal_key]["totp_secret"] = resolved_secret
                _persist_locked()

    return json.dumps(
        {
            "success": True,
            "principal_name": principal_key or None,
            **totp_info,
        }
    )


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
    target_url: str | None = None,
) -> dict[str, str]:
    """Build headers for a specific principal and target URL (or strip auth when ``None``)."""
    stripped = {
        k: v for k, v in base_headers.items() if k.strip().lower() not in _AUTH_HEADER_NAMES
    }
    if principal_rec is None:
        return stripped
    resolved = resolve_session_for_origin(principal_rec, target_url)
    auth_headers = resolved.get("auth_headers") or {}
    if isinstance(auth_headers, dict):
        for k, v in auth_headers.items():
            stripped[str(k)] = str(v)
    cookies = resolved.get("cookies") or {}
    if isinstance(cookies, dict) and cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        existing_cookie = stripped.get("Cookie")
        if existing_cookie:
            stripped["Cookie"] = f"{existing_cookie}; {cookie_str}"
        else:
            stripped["Cookie"] = cookie_str
    return stripped


def _substitute_csrf_in_body(body: str, target_csrf: str) -> str:
    """Replace anti-CSRF tokens inside JSON or form bodies."""
    try:
        parsed_body = json.loads(body)
        if isinstance(parsed_body, dict):
            updated = False
            for csrf_key in ("csrf_token", "csrfToken", "_csrf", "authenticity_token", "token"):
                if csrf_key in parsed_body:
                    parsed_body[csrf_key] = target_csrf
                    updated = True
            if updated:
                return json.dumps(parsed_body)
    except (json.JSONDecodeError, TypeError, ValueError):
        pass

    result = body
    for csrf_key in ("csrf_token", "csrfToken", "_csrf", "authenticity_token"):
        pattern = rf"({csrf_key}=)([^&]+)"
        if re.search(pattern, result, re.IGNORECASE):
            result = re.sub(pattern, rf"\g<1>{target_csrf}", result, flags=re.IGNORECASE)
    return result


def _substitute_principal_tokens(
    headers: dict[str, str],
    body: str | None,
    source_rec: dict[str, Any] | None,
    target_rec: dict[str, Any] | None,
) -> tuple[dict[str, str], str | None]:
    """Substitute anti-CSRF tokens and tenant IDs when pivoting to another principal."""
    if target_rec is None:
        return headers, body

    new_headers = dict(headers)
    new_body = body

    target_csrf = str(target_rec.get("csrf_token") or "").strip()
    if target_csrf:
        for h in list(new_headers.keys()):
            if h.lower() in ("x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrf", "x-csrftoken"):
                new_headers[h] = target_csrf

        if new_body:
            new_body = _substitute_csrf_in_body(new_body, target_csrf)

    target_tenant = str(target_rec.get("tenant_id") or "").strip()
    source_tenant = str((source_rec or {}).get("tenant_id") or "").strip()
    if target_tenant and source_tenant and target_tenant != source_tenant:
        for h in list(new_headers.keys()):
            if h.lower() in ("x-tenant-id", "x-tenant", "x-org-id", "x-organization-id"):
                new_headers[h] = target_tenant

    return new_headers, new_body


@function_tool(strict_mode=False)
async def replay_across_principals(
    ctx: RunContextWrapper,
    request_id: str,
    owner_principal: str,
    attacker_principal: str,
    include_unauth: bool = True,
    extra_owner_canaries: list[str] | None = None,
    substitute_entities: bool = False,
) -> str:
    """Execute deep single-endpoint differential authorization replay across authenticated sessions.

    Dispatches synchronized replays across owner, attacker, and unauthenticated sessions via
    Caido with automatic anti-CSRF token handling and canary leak detection. When
    ``substitute_entities=True``, automatically swaps owner object IDs with attacker object
    IDs across URL paths, queries, custom headers, and JSON request bodies using the Entity
    Relationship Graph (ERG).

    Args:
        request_id: Caido request ID (from ``list_requests``) to replay across principals.
        owner_principal: Registered name of the resource owner (e.g. ``user_b``).
        attacker_principal: Registered name of the cross-account tester (e.g. ``user_a``).
        include_unauth: Whether to also send an unauthenticated replay (auth headers stripped)
            to rule out public endpoints. Default ``True``.
        extra_owner_canaries: Optional additional private strings/IDs belonging to the
            owner to check for leakage in the attacker response.
        substitute_entities: Whether to swap owner entity IDs with attacker entity IDs using
            the Entity Relationship Graph (ERG). Default ``False``.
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
            target_url = full_url
            hdrs = _overlay_principal_headers(components["headers"], rec, target_url=target_url)
            body = components["body"]
            if rec is not None and rec.get("name") != owner_rec.get("name"):
                hdrs, body = _substitute_principal_tokens(hdrs, body, owner_rec, rec)
                if substitute_entities:
                    target_url, hdrs, body, _ = substitute_omni_zone_ids(
                        url=target_url,
                        headers=hdrs,
                        body=body,
                        source_principal=owner_rec["name"],
                        target_principal=rec["name"],
                    )
            try:
                conn, raw_bytes = caido_api.build_raw_request(
                    method=components["method"],
                    url=target_url,
                    headers=hdrs,
                    body=body,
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
                    "error": replay_res.get("error"),
                }
            except Exception as exc:  # noqa: BLE001
                logger.warning("replay_across_principals probe failed for %s: %s", target_url, exc)
                return {
                    "request_id": None,
                    "session_id": None,
                    "status_code": 0,
                    "body": "",
                    "length": 0,
                    "error": str(exc),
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
async def _audit_single_request(
    caido_client: Any,
    req_id: str,
    owner_rec: dict[str, Any],
    attacker_rec: dict[str, Any],
    include_unauth: bool,
    canaries: list[str],
    substitute_entities: bool = False,
) -> dict[str, Any] | None:
    """Audit one request across owner, attacker, and unauth principals."""
    orig = await caido_api.get_request_with_client(caido_client, req_id, part="request")
    if orig is None or orig.request.raw is None:
        return None
    raw_str = orig.request.raw.decode("utf-8", errors="replace")
    components = caido_api.parse_raw_request(raw_str)
    full_url = caido_api.full_url_from_components(orig.request, components, {})

    async def _send_for(rec: dict[str, Any] | None) -> dict[str, Any]:
        target_url = full_url
        hdrs = _overlay_principal_headers(components["headers"], rec, target_url=target_url)
        body = components["body"]
        if rec is not None and rec.get("name") != owner_rec.get("name"):
            hdrs, body = _substitute_principal_tokens(hdrs, body, owner_rec, rec)
            if substitute_entities:
                target_url, hdrs, body, _ = substitute_omni_zone_ids(
                    url=target_url,
                    headers=hdrs,
                    body=body,
                    source_principal=owner_rec["name"],
                    target_principal=rec["name"],
                )
        try:
            conn, raw_bytes = caido_api.build_raw_request(
                method=components["method"],
                url=target_url,
                headers=hdrs,
                body=body,
            )
            replay_res = await caido_api.replay_send_raw(
                caido_client, raw=raw_bytes, connection=conn
            )
            parsed_resp = caido_api.parse_raw_response(replay_res.get("response_raw")) or {}
            return {
                "request_id": replay_res.get("request_id"),
                "status_code": int(parsed_resp.get("status_code") or 0),
                "body": str(parsed_resp.get("body") or ""),
                "length": int(parsed_resp.get("length") or 0),
                "error": replay_res.get("error"),
            }
        except Exception as exc:  # noqa: BLE001
            logger.warning("audit_access_matrix probe failed for %s: %s", target_url, exc)
            return {
                "request_id": None,
                "status_code": 0,
                "body": "",
                "length": 0,
                "error": str(exc),
            }

    owner_probe = await _send_for(owner_rec)
    attacker_probe = await _send_for(attacker_rec)
    unauth_probe = await _send_for(None) if include_unauth else None

    # Handle transport/network failures gracefully
    if owner_probe["status_code"] == 0 or attacker_probe["status_code"] == 0:
        err_detail = owner_probe.get("error") or attacker_probe.get("error") or "Transport error"
        return {
            "request_id": req_id,
            "method": components["method"],
            "url": full_url,
            "is_vulnerable": False,
            "verdict": "transport_error",
            "reason": f"Audit probe encountered transport error: {err_detail}",
            "leaked_canaries": [],
            "owner_status": owner_probe["status_code"],
            "attacker_status": attacker_probe["status_code"],
            "unauth_status": unauth_probe["status_code"] if unauth_probe else None,
            "http_exchange_ids": [
                rid
                for rid in (
                    owner_probe.get("request_id"),
                    attacker_probe.get("request_id"),
                    unauth_probe.get("request_id") if unauth_probe else None,
                )
                if rid
            ],
        }

    analysis = analyze_differential_responses(
        owner_status=owner_probe["status_code"],
        owner_body=owner_probe["body"],
        attacker_status=attacker_probe["status_code"],
        attacker_body=attacker_probe["body"],
        unauth_status=unauth_probe["status_code"] if unauth_probe else None,
        unauth_body=unauth_probe["body"] if unauth_probe else None,
        owner_canaries=canaries,
    )
    exchange_ids = [
        rid
        for rid in (
            owner_probe.get("request_id"),
            attacker_probe.get("request_id"),
            unauth_probe.get("request_id") if unauth_probe else None,
        )
        if rid
    ]
    return {
        "request_id": req_id,
        "method": components["method"],
        "url": full_url,
        "is_vulnerable": analysis.get("is_vulnerable", False),
        "verdict": analysis.get("verdict", "inconclusive"),
        "reason": analysis.get("reason", ""),
        "leaked_canaries": analysis.get("leaked_canaries", []),
        "owner_status": owner_probe["status_code"],
        "attacker_status": attacker_probe["status_code"],
        "unauth_status": unauth_probe["status_code"] if unauth_probe else None,
        "http_exchange_ids": exchange_ids,
    }


@function_tool(timeout=180, strict_mode=False)
async def audit_access_matrix(
    ctx: RunContextWrapper,
    request_ids: list[str],
    owner_principal: str,
    attacker_principal: str,
    include_unauth: bool = True,
    extra_owner_canaries: list[str] | None = None,
    substitute_entities: bool = False,
) -> str:
    """Run automated differential authorization matrix testing across all authenticated personas.

    Essential primary tool for discovering BOLA/IDOR, tenant isolation bypasses, and horizontal
    privilege escalation in multi-tenant SaaS applications. Iterates through candidate
    ``request_ids``, automatically resolves origin-scoped credentials for ``owner_principal`` and
    ``attacker_principal``, replays them via Caido, evaluates responses against registered canaries
    and ERG entity mappings, and groups results into verified vulnerable BOLA/IDOR endpoints,
    properly enforced endpoints, and public resources.

    Args:
        request_ids: List of Caido request IDs to audit (up to 50 per call).
        owner_principal: Registered name of the resource owner (e.g. ``user_b``).
        attacker_principal: Registered name of the cross-account tester (e.g. ``user_a``).
        include_unauth: Whether to send unauthenticated replays to rule out public endpoints.
            Default ``True``.
        extra_owner_canaries: Optional additional private strings/IDs belonging to the
            owner to check for leakage in attacker responses.
        substitute_entities: Whether to swap owner entity IDs with attacker entity IDs using
            the Entity Relationship Graph (ERG). Default ``False``.
    """
    owner_rec = get_principal_record(owner_principal)
    attacker_rec = get_principal_record(attacker_principal)
    if owner_rec is None:
        return json.dumps(
            {
                "success": False,
                "error": f"Owner principal '{owner_principal}' is not registered.",
            }
        )
    if attacker_rec is None:
        return json.dumps(
            {
                "success": False,
                "error": f"Attacker principal '{attacker_principal}' is not registered.",
            }
        )

    client = await _ctx_client(ctx)
    if client is None:
        return json.dumps({"success": False, "error": "Caido client not available in run context"})

    canaries = list(owner_rec.get("owned_canaries") or [])
    for item in extra_owner_canaries or []:
        cand = str(item).strip()
        if cand and cand not in canaries:
            canaries.append(cand)

    capped_ids = [str(rid).strip() for rid in (request_ids or []) if str(rid).strip()][:50]
    if not capped_ids:
        return json.dumps({"success": False, "error": "No request_ids provided to audit"})

    async def _run_matrix(caido_client: Any) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for rid in capped_ids:
            try:
                rec = await _audit_single_request(
                    caido_client,
                    rid,
                    owner_rec=owner_rec,
                    attacker_rec=attacker_rec,
                    include_unauth=include_unauth,
                    canaries=canaries,
                    substitute_entities=substitute_entities,
                )
                if rec is not None:
                    results.append(rec)
            except Exception as req_exc:  # noqa: BLE001
                logger.warning(
                    "audit_access_matrix skipped failed request %s: %s", rid, req_exc
                )
                results.append({
                    "request_id": rid,
                    "method": "UNKNOWN",
                    "url": "UNKNOWN",
                    "is_vulnerable": False,
                    "verdict": "transport_error",
                    "reason": f"Audit of request {rid} encountered transport error: {req_exc!s}",
                    "leaked_canaries": [],
                    "owner_status": 0,
                    "attacker_status": 0,
                    "unauth_status": None,
                    "http_exchange_ids": [],
                })
        return results

    try:
        matrix_results = await _caido_call(client, _run_matrix)
    except Exception as exc:  # noqa: BLE001
        return json.dumps({"success": False, "error": f"audit_access_matrix failed: {exc}"})

    vulnerable_endpoints = [r for r in matrix_results if r["is_vulnerable"]]
    enforced_endpoints = [
        r
        for r in matrix_results
        if r["verdict"] in {
            "enforced",
            "enforced_no_canary_leak",
            "false_positive_silent_enforcement",
            "attacker_denied",
        }
    ]
    public_endpoints = [
        r
        for r in matrix_results
        if r["verdict"] in {"public_resource", "false_positive_public_resource"}
    ]
    failed_endpoints = [
        r
        for r in matrix_results
        if r["verdict"] in {"transport_error", "error"}
    ]
    inconclusive_endpoints = [
        r
        for r in matrix_results
        if not r["is_vulnerable"]
        and r not in enforced_endpoints
        and r not in public_endpoints
        and r not in failed_endpoints
    ]

    summary_parts = [
        f"Audited {len(matrix_results)} endpoint(s): {len(vulnerable_endpoints)} vulnerable "
        f"(BOLA/IDOR), {len(enforced_endpoints)} enforced, {len(public_endpoints)} public."
    ]
    if failed_endpoints:
        summary_parts.append(f" {len(failed_endpoints)} failed with transport/network errors.")
    summary = "".join(summary_parts)

    return json.dumps(
        {
            "success": True,
            "owner_principal": owner_rec["name"],
            "attacker_principal": attacker_rec["name"],
            "total_audited": len(matrix_results),
            "vulnerable_endpoints": vulnerable_endpoints,
            "enforced_endpoints": enforced_endpoints,
            "public_endpoints": public_endpoints,
            "failed_endpoints": failed_endpoints,
            "inconclusive_endpoints": inconclusive_endpoints,
            "summary": summary,
        },
        ensure_ascii=False,
        default=str,
    )
