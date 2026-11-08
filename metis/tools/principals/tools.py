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
import contextlib
import hashlib
import hmac
import json
import logging
import re
import secrets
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
    add_entity,
    clear_erg,
    extract_entities_from_payload,
    get_cross_principal_fk_candidates,
    get_entities_for_principal,
    hydrate_erg_from_disk,
    register_canary_callback,
    substitute_omni_zone_ids,
)
from metis.tools.principals.gateway import (
    extract_profile_cookies_and_storage,
    harvest_session_from_dict,
    register_tri_profiles,
)
from metis.tools.proxy import caido_api
from metis.tools.proxy.tools import _call as _caido_call
from metis.tools.proxy.tools import _ctx_client


logger = logging.getLogger(__name__)

_principals_storage: dict[str, dict[str, Any]] = {}
_principals_lock = threading.RLock()
_principals_path: Path | None = None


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


_STATE_MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_DYNAMIC_TOKEN_RE = re.compile(
    r"(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))"
)


def _normalize_state_body(body: str | None) -> str:
    if not body:
        return ""
    return _DYNAMIC_TOKEN_RE.sub("<DYN>", body.strip())


def _is_mutation_ack_body(status_code: int, body: str) -> bool:
    """Return True when a 2xx response looks like a state-change acknowledgement."""
    if status_code in (201, 202, 204):
        return True
    stripped = (body or "").strip()
    if not stripped and 200 <= status_code < 300:
        return True
    try:
        parsed = json.loads(stripped)
    except (json.JSONDecodeError, TypeError, ValueError):
        return False
    if not isinstance(parsed, dict):
        return False
    if parsed.get("error") or parsed.get("errors") or parsed.get("success") is False:
        return False
    ack_keys = {"status", "success", "ok", "updated", "deleted", "message", "result", "id"}
    return bool(ack_keys.intersection(k.lower() for k in parsed))


def _classify_write_mutation_probe(
    *,
    norm_method: str,
    owner_status: int,
    owner_body: str,
    attacker_status: int,
    attacker_body: str,
    leaked_canaries: list[str],
    target_has_owner_id: bool,
    post_mutation_owner_status: int | None,
    post_mutation_owner_body: str | None,
) -> dict[str, Any] | None:
    if post_mutation_owner_status is not None:
        owner_deleted = (
            200 <= owner_status < 300 and post_mutation_owner_status in {404, 410}
        ) or (norm_method == "DELETE" and owner_status in {404, 410})
        owner_mutated = (
            200 <= owner_status < 300
            and 200 <= post_mutation_owner_status < 300
            and post_mutation_owner_body is not None
            and _normalize_state_body(owner_body) != _normalize_state_body(post_mutation_owner_body)
        )
        if owner_deleted or owner_mutated:
            return {
                "verdict": "vulnerable_state_mutation_idor",
                "is_vulnerable": True,
                "reason": (
                    f"Cross-principal state-mutating {norm_method} succeeded (HTTP {attacker_status}) "
                    f"and altered owner resource state (owner status {owner_status} -> "
                    f"{post_mutation_owner_status})."
                ),
                "leaked_canaries": leaked_canaries,
            }

    if _is_mutation_ack_body(attacker_status, attacker_body):
        if target_has_owner_id and norm_method in {"PUT", "PATCH", "DELETE"} and (
            200 <= owner_status < 300 or owner_status in {404, 410}
        ):
            return {
                "verdict": "vulnerable_state_mutation_idor",
                "is_vulnerable": True,
                "reason": (
                    f"Attacker executed {norm_method} against an owner-scoped resource ID and "
                    f"received mutation acknowledgement HTTP {attacker_status} while unauthenticated "
                    "access was rejected."
                ),
                "leaked_canaries": leaked_canaries,
            }
        return {
            "verdict": "suspect_write_bola_verify_state",
            "is_vulnerable": False,
            "reason": (
                f"Attacker received HTTP {attacker_status} mutation acknowledgement on {norm_method} "
                "without owner canary reflection. Perform a follow-up GET as owner to verify "
                "whether the victim's resource state was modified or created."
            ),
            "leaked_canaries": [],
        }
    return None


def _classify_2xx_probe(  # noqa: PLR0911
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
    method: str = "GET",
    target_has_owner_id: bool = False,
    post_mutation_owner_status: int | None = None,
    post_mutation_owner_body: str | None = None,
) -> dict[str, Any] | None:
    norm_method = (method or "GET").strip().upper()
    is_write_method = norm_method in _STATE_MUTATING_METHODS

    if (
        not is_write_method
        and _is_empty_collection_body(attacker_body)
        and not _is_empty_collection_body(owner_body)
    ):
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

    # State-mutating / Write BOLA verification (POST / PUT / PATCH / DELETE):
    # Write endpoints often return 204 No Content or {"status": "ok"} without echoing owner canaries.
    unauth_rejected = (
        unauth_status is None
        or unauth_status >= 400
        or unauth_status in {301, 302, 303, 307, 308}
    )
    if is_write_method and unauth_rejected:
        write_verdict = _classify_write_mutation_probe(
            norm_method=norm_method,
            owner_status=owner_status,
            owner_body=owner_body,
            attacker_status=attacker_status,
            attacker_body=attacker_body,
            leaked_canaries=leaked_canaries,
            target_has_owner_id=target_has_owner_id,
            post_mutation_owner_status=post_mutation_owner_status,
            post_mutation_owner_body=post_mutation_owner_body,
        )
        if write_verdict is not None:
            return write_verdict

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


def classify_waf_or_session_expiry(
    status_code: int,
    headers: dict[str, Any] | None = None,
    body: str | None = None,
) -> dict[str, Any]:
    """Fingerprint WAF/anti-bot challenges and expired session tokens vs app-level authz."""
    hdr_map = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    lower_body = (body or "").lower()

    # 1. WAF / Anti-Bot Challenge Fingerprinting
    waf_provider: str | None = None
    waf_reason: str | None = None
    cf_mitigated = hdr_map.get("cf-mitigated", "").lower()
    server_hdr = hdr_map.get("server", "").lower()

    if "challenge" in cf_mitigated or (
        status_code in (403, 429, 503)
        and (
            "just a moment..." in lower_body
            or "__cf_chl_" in lower_body
            or "cf-chl-bypass" in lower_body
            or "attention required! | cloudflare" in lower_body
            or "error code: 1020" in lower_body
            or "error code: 1015" in lower_body
        )
    ):
        waf_provider = "Cloudflare"
        waf_reason = "Cloudflare challenge/mitigation page"
    elif status_code in (403, 429, 503) and (
        "akamaighost" in server_hdr
        or ("access denied" in lower_body and "reference #" in lower_body)
        or "edgesuite.net" in lower_body
    ):
        waf_provider = "Akamai"
        waf_reason = "Akamai Ghost edge block page"
    elif status_code in (403, 429, 503) and (
        "x-datadome" in hdr_map
        or "x-datadome-cid" in hdr_map
        or "captcha-delivery.com" in lower_body
    ):
        waf_provider = "DataDome"
        waf_reason = "DataDome anti-bot challenge"
    elif status_code in (403, 429, 503) and (
        "_pxappid" in lower_body or "px-captcha" in lower_body
    ):
        waf_provider = "PerimeterX"
        waf_reason = "PerimeterX/HUMAN bot challenge"
    elif status_code in (403, 429, 503) and (
        "waf" in hdr_map.get("x-amzn-errortype", "").lower()
        or "x-amzn-waf-action" in hdr_map
        or ("the request could not be satisfied" in lower_body and "cloudfront" in lower_body)
    ):
        waf_provider = "AWS WAF"
        waf_reason = "AWS WAF / CloudFront edge block"
    elif status_code == 429:
        waf_provider = "RateLimiter"
        waf_reason = "HTTP 429 Too Many Requests rate limiting"

    if waf_provider is not None:
        return {
            "is_waf_challenge": True,
            "waf_provider": waf_provider,
            "is_session_expired": False,
            "reason": waf_reason,
        }

    # 2. Session / JWT Expiration Fingerprinting
    www_auth = hdr_map.get("www-authenticate", "").lower()
    expired_sigs = (
        "jwt expired",
        "token_expired",
        "token has expired",
        "session_expired",
        "session has expired",
        "access token expired",
        "id token has expired",
        "signature has expired",
        "invalid_token",
    )
    if status_code in (401, 403):
        if "invalid_token" in www_auth or "expired" in www_auth:
            return {
                "is_waf_challenge": False,
                "waf_provider": None,
                "is_session_expired": True,
                "reason": f"WWW-Authenticate header indicates expired/invalid token ({www_auth})",
            }
        for sig in expired_sigs:
            if sig in lower_body:
                return {
                    "is_waf_challenge": False,
                    "waf_provider": None,
                    "is_session_expired": True,
                    "reason": f"Response body contains session expiration marker '{sig}'",
                }

    return {
        "is_waf_challenge": False,
        "waf_provider": None,
        "is_session_expired": False,
        "reason": None,
    }


def analyze_differential_responses(  # noqa: PLR0911
    *,
    owner_status: int,
    owner_body: str,
    attacker_status: int,
    attacker_body: str,
    unauth_status: int | None = None,
    unauth_body: str | None = None,
    owner_canaries: list[str] | None = None,
    method: str = "GET",
    target_has_owner_id: bool = False,
    post_mutation_owner_status: int | None = None,
    post_mutation_owner_body: str | None = None,
    owner_headers: dict[str, Any] | None = None,
    attacker_headers: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministically classify a cross-principal authorization probe.

    Distinguishes genuine BOLA/IDOR data exposure and state-mutating write BOLA from:
    1. Enforced authorization (401/403/404 or missing owner data).
    2. Silent filtering false positives (200 OK with empty array/null).
    3. Public resource false positives (unauthenticated request receives same data).
    4. WAF/Anti-Bot challenges (Cloudflare/Akamai/DataDome/AWS WAF 403/429/503) and
       mid-scan session/JWT expiration (`stale_owner_session` / `stale_attacker_session`).
    """
    canaries = [c.strip() for c in (owner_canaries or []) if c and c.strip()]
    leaked_canaries = [c for c in canaries if c in (attacker_body or "")]
    unauth_canaries = [c for c in canaries if unauth_body is not None and c in (unauth_body or "")]

    owner_diag = classify_waf_or_session_expiry(owner_status, owner_headers, owner_body)
    attacker_diag = classify_waf_or_session_expiry(attacker_status, attacker_headers, attacker_body)

    if owner_diag["is_waf_challenge"]:
        return {
            "verdict": "waf_challenged",
            "is_vulnerable": False,
            "waf_provider": owner_diag["waf_provider"],
            "reason": (
                f"Owner baseline probe was intercepted by {owner_diag['waf_provider']} "
                f"({owner_diag['reason']}) with HTTP {owner_status}."
            ),
            "bypass_advisory": (
                "WAF/rate-limit challenge detected. Use harvest_browser_telemetry_cookies or "
                "generate_waf_evasion_variants before re-testing."
            ),
            "leaked_canaries": [],
        }

    if attacker_diag["is_waf_challenge"]:
        return {
            "verdict": "waf_challenged",
            "is_vulnerable": False,
            "waf_provider": attacker_diag["waf_provider"],
            "reason": (
                f"Attacker probe was intercepted by {attacker_diag['waf_provider']} "
                f"({attacker_diag['reason']}) with HTTP {attacker_status}. This is an edge WAF "
                "challenge, NOT application-level RBAC/BOLA enforcement."
            ),
            "bypass_advisory": (
                "Do NOT mark this endpoint as enforced! Edge WAF intercepted the probe. "
                "Harvest clearance cookies or adjust request headers/pacing."
            ),
            "leaked_canaries": [],
        }

    norm_method = (method or "GET").strip().upper()
    if owner_diag["is_session_expired"] or (owner_status == 401 and norm_method != "DELETE"):
        return {
            "verdict": "stale_owner_session",
            "is_vulnerable": False,
            "reason": (
                f"Owner baseline probe failed with HTTP {owner_status} "
                f"({owner_diag.get('reason') or 'owner session/JWT expired or unauthorized'}). "
                "Cannot evaluate cross-principal access control with an expired owner session."
            ),
            "remediation_hint": (
                "Call refresh_principal_session for the owner principal to renew expired "
                "JWT/cookies before re-running BOLA/IDOR checks."
            ),
            "leaked_canaries": [],
        }

    if attacker_diag["is_session_expired"]:
        return {
            "verdict": "stale_attacker_session",
            "is_vulnerable": False,
            "reason": (
                f"Attacker probe failed due to expired session/JWT ({attacker_diag['reason']}) "
                f"with HTTP {attacker_status}. An expired token does not prove authorization is enforced."
            ),
            "remediation_hint": (
                "Call refresh_principal_session for the attacker principal to renew its session "
                "before testing cross-account access."
            ),
            "leaked_canaries": [],
        }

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
            method=method,
            target_has_owner_id=target_has_owner_id,
            post_mutation_owner_status=post_mutation_owner_status,
            post_mutation_owner_body=post_mutation_owner_body,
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
) -> dict[str, Any]:
    """Register or update an authenticated security principal (Python API)."""
    key = (name or "").strip().lower()
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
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
            "updated_at": now,
        }
        _principals_storage[key] = record
        _persist_locked()
    return {"success": True, "principal": record}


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
) -> str:
    """Register or update an authenticated security principal for cross-account and subdomain tests.

    Supports storing both reusable login credentials (``username``, ``password``,
    ``totp_secret``) and origin-scoped sessions (``origin="https://sub.example.com"``)
    so subdomain sessions never overwrite main-domain sessions.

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
        )
    )


def _register_profile_sessions_impl(
    user_a_cookies: dict[str, str] | None = None,
    user_a_auth_headers: dict[str, str] | None = None,
    user_a_storage: dict[str, str] | None = None,
    user_a_canaries: list[str] | None = None,
    user_b_cookies: dict[str, str] | None = None,
    user_b_auth_headers: dict[str, str] | None = None,
    user_b_storage: dict[str, str] | None = None,
    user_b_canaries: list[str] | None = None,
    user_c_cookies: dict[str, str] | None = None,
    user_c_auth_headers: dict[str, str] | None = None,
    user_c_storage: dict[str, str] | None = None,
    user_c_canaries: list[str] | None = None,
    origin: str | None = None,
) -> str:
    if user_a_cookies is None and user_a_storage is None and user_a_auth_headers is None:
        c_a, s_a, can_a = extract_profile_cookies_and_storage("/workspace/.metis/profiles/user_a")
        if c_a or s_a:
            user_a_cookies = c_a or None
            user_a_storage = s_a or None
            if can_a and not user_a_canaries:
                user_a_canaries = can_a

    if user_b_cookies is None and user_b_storage is None and user_b_auth_headers is None:
        c_b, s_b, can_b = extract_profile_cookies_and_storage("/workspace/.metis/profiles/user_b")
        if c_b or s_b:
            user_b_cookies = c_b or None
            user_b_storage = s_b or None
            if can_b and not user_b_canaries:
                user_b_canaries = can_b

    sess_c: HarvestedSession | None = None
    if user_c_cookies is None and user_c_storage is None and user_c_auth_headers is None:
        c_c, s_c, can_c = extract_profile_cookies_and_storage("/workspace/.metis/profiles/user_c")
        if c_c or s_c:
            user_c_cookies = c_c or None
            user_c_storage = s_c or None
            if can_c and not user_c_canaries:
                user_c_canaries = can_c

    sess_a = harvest_session_from_dict(
        name="user_a",
        role="owner",
        cookies=user_a_cookies,
        local_storage=user_a_storage,
        captured_headers=user_a_auth_headers,
        origin=origin,
        extra_canaries=user_a_canaries,
        notes="Session registered for User A (Owner - Protected from ATO)",
    )
    sess_b = harvest_session_from_dict(
        name="user_b",
        role="attacker",
        cookies=user_b_cookies,
        local_storage=user_b_storage,
        captured_headers=user_b_auth_headers,
        origin=origin,
        extra_canaries=user_b_canaries,
        notes="Session registered for User B (Attacker - Protected from ATO)",
    )
    if user_c_cookies or user_c_auth_headers or user_c_storage:
        sess_c = harvest_session_from_dict(
            name="user_c",
            role="ato_target",
            cookies=user_c_cookies,
            local_storage=user_c_storage,
            captured_headers=user_c_auth_headers,
            origin=origin,
            extra_canaries=user_c_canaries,
            notes="Session registered for User C (Dedicated ATO / Auth testing target)",
        )

    result = register_tri_profiles(sess_a, sess_b, sess_c, origin=origin)
    return json.dumps(result)


@function_tool(strict_mode=False)
def register_tri_profile_sessions(
    user_a_cookies: dict[str, str] | None = None,
    user_a_auth_headers: dict[str, str] | None = None,
    user_a_storage: dict[str, str] | None = None,
    user_a_canaries: list[str] | None = None,
    user_b_cookies: dict[str, str] | None = None,
    user_b_auth_headers: dict[str, str] | None = None,
    user_b_storage: dict[str, str] | None = None,
    user_b_canaries: list[str] | None = None,
    user_c_cookies: dict[str, str] | None = None,
    user_c_auth_headers: dict[str, str] | None = None,
    user_c_storage: dict[str, str] | None = None,
    user_c_canaries: list[str] | None = None,
    origin: str | None = None,
) -> str:
    """Register tri- or quad-profile sessions (User A, User B, User C, Unauth) for differential and ATO testing."""
    return _register_profile_sessions_impl(
        user_a_cookies=user_a_cookies,
        user_a_auth_headers=user_a_auth_headers,
        user_a_storage=user_a_storage,
        user_a_canaries=user_a_canaries,
        user_b_cookies=user_b_cookies,
        user_b_auth_headers=user_b_auth_headers,
        user_b_storage=user_b_storage,
        user_b_canaries=user_b_canaries,
        user_c_cookies=user_c_cookies,
        user_c_auth_headers=user_c_auth_headers,
        user_c_storage=user_c_storage,
        user_c_canaries=user_c_canaries,
        origin=origin,
    )


@function_tool(strict_mode=False)
def register_quad_profile_sessions(
    user_a_cookies: dict[str, str] | None = None,
    user_a_auth_headers: dict[str, str] | None = None,
    user_a_storage: dict[str, str] | None = None,
    user_a_canaries: list[str] | None = None,
    user_b_cookies: dict[str, str] | None = None,
    user_b_auth_headers: dict[str, str] | None = None,
    user_b_storage: dict[str, str] | None = None,
    user_b_canaries: list[str] | None = None,
    user_c_cookies: dict[str, str] | None = None,
    user_c_auth_headers: dict[str, str] | None = None,
    user_c_storage: dict[str, str] | None = None,
    user_c_canaries: list[str] | None = None,
    origin: str | None = None,
) -> str:
    """Register quad-profile sessions (User A Owner, User B Attacker, User C ATO Target, Unauth) for differential and ATO testing."""
    return _register_profile_sessions_impl(
        user_a_cookies=user_a_cookies,
        user_a_auth_headers=user_a_auth_headers,
        user_a_storage=user_a_storage,
        user_a_canaries=user_a_canaries,
        user_b_cookies=user_b_cookies,
        user_b_auth_headers=user_b_auth_headers,
        user_b_storage=user_b_storage,
        user_b_canaries=user_b_canaries,
        user_c_cookies=user_c_cookies,
        user_c_auth_headers=user_c_auth_headers,
        user_c_storage=user_c_storage,
        user_c_canaries=user_c_canaries,
        origin=origin,
    )


@function_tool(strict_mode=False)
async def launch_interactive_browser_gateway(
    ctx: RunContextWrapper,
    target_url: str,
    login_url: str | None = None,
) -> str:
    """Launch the interactive tri-profile noVNC web browser gateway for manual authentication.

    Spawns the virtual desktop (Xvfb + fluxbox + x11vnc + websockify) and opens two Chromium
    windows (User A and User B) on the target login page. Returns the clickable noVNC URL
    so the human operator can open it in their browser and log in directly.

    Args:
        ctx: SDK tool context carrying the active sandbox session.
        target_url: The primary target URL or application root.
        login_url: Optional explicit login URL (e.g. "https://login.example.com").
    """
    ctx_dict = ctx.context if isinstance(ctx.context, dict) else {}
    sandbox_session = ctx_dict.get("sandbox_session")
    if sandbox_session is None or not hasattr(sandbox_session, "exec"):
        return json.dumps(
            {
                "success": False,
                "error": "Sandbox session not available in context to launch VNC gateway",
            }
        )

    from metis.tools.principals.gateway import launch_interactive_vnc_gateway  # noqa: PLC0415

    try:
        vnc_url = await launch_interactive_vnc_gateway(
            sandbox_session,
            target_url=target_url,
            login_url=login_url,
        )
        return json.dumps(
            {
                "success": True,
                "vnc_url": vnc_url,
                "message": (
                    f"Interactive Tri-Profile Browser Gateway launched at {vnc_url}. "
                    "Two browser windows are open for User A and User B. Please log in and "
                    "reply when done."
                ),
            }
        )
    except Exception as exc:  # noqa: BLE001
        return json.dumps(
            {
                "success": False,
                "error": f"Failed to launch interactive browser gateway: {exc}",
            }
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
        entry["registered_origins"] = sorted((entry.get("sessions_by_origin") or {}).keys())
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
                    "headers": dict(parsed_resp.get("headers") or {}),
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
                    "headers": {},
                    "body": "",
                    "length": 0,
                    "error": str(exc),
                }

        req_method = str(components.get("method") or "GET").upper()
        if req_method == "DELETE":
            unauth_probe = await _send_for(None) if include_unauth else None
            attacker_probe = await _send_for(attacker_rec)
            owner_probe = await _send_for(owner_rec)
            post_owner_probe = owner_probe
        else:
            owner_probe = await _send_for(owner_rec)
            owner_diag = classify_waf_or_session_expiry(
                owner_probe["status_code"], owner_probe.get("headers"), owner_probe["body"]
            )
            if owner_diag["is_session_expired"] or owner_probe["status_code"] == 401:
                refreshed = await _try_auto_refresh_principal(caido_client, owner_rec, full_url)
                if refreshed is not None:
                    owner_rec.update(refreshed)
                    owner_probe = await _send_for(owner_rec)
            attacker_probe = await _send_for(attacker_rec)
            unauth_probe = await _send_for(None) if include_unauth else None
            post_owner_probe = None
            if (
                req_method in _STATE_MUTATING_METHODS
                and 200 <= attacker_probe["status_code"] < 300
                and (unauth_probe is None or not (200 <= unauth_probe["status_code"] < 300))
            ):
                post_owner_probe = await _send_for(owner_rec)

        return {
            "method": req_method,
            "url": full_url,
            "body": components.get("body"),
            "owner": owner_probe,
            "attacker": attacker_probe,
            "unauth": unauth_probe,
            "post_owner": post_owner_probe,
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
    post_owner_data = probes.get("post_owner")
    has_owner_ref = _request_references_owner(
        str(probes.get("url") or ""),
        probes.get("body"),
        canaries,
        owner_rec["name"],
    )
    analysis = analyze_differential_responses(
        owner_status=probes["owner"]["status_code"],
        owner_body=probes["owner"]["body"],
        attacker_status=probes["attacker"]["status_code"],
        attacker_body=probes["attacker"]["body"],
        unauth_status=unauth_data["status_code"] if unauth_data else None,
        unauth_body=unauth_data["body"] if unauth_data else None,
        owner_canaries=canaries,
        method=str(probes.get("method") or "GET"),
        target_has_owner_id=has_owner_ref,
        post_mutation_owner_status=(
            post_owner_data["status_code"] if post_owner_data else None
        ),
        post_mutation_owner_body=(
            post_owner_data["body"] if post_owner_data else None
        ),
        owner_headers=probes["owner"].get("headers"),
        attacker_headers=probes["attacker"].get("headers"),
    )
    exchange_ids = [
        rid
        for rid in (
            probes["owner"].get("request_id"),
            probes["attacker"].get("request_id"),
            unauth_data.get("request_id") if unauth_data else None,
            post_owner_data.get("request_id")
            if post_owner_data and post_owner_data is not probes["owner"]
            else None,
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


def _request_references_owner(
    url: str,
    body: str | None,
    canaries: list[str],
    owner_name: str,
) -> bool:
    """Return True if the request URL or body contains an owner entity ID or resource path ID."""
    owner_ids = [str(e.get("id") or "") for e in get_entities_for_principal(owner_name)]
    tokens = [t for t in [*canaries, *owner_ids] if t and len(t) >= 2]
    haystack = f"{url}\n{body or ''}"
    if any(tok in haystack for tok in tokens):
        return True
    segments = [s for s in urlsplit(url).path.split("/") if s]
    return any(
        idx > 0
        and segments[idx - 1].lower() not in ("api", "v1", "v2", "v3", "v4", "rest", "graphql")
        and (s.isdigit() or "-" in s or "_" in s)
        for idx, s in enumerate(segments)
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
    """Audit one request across owner, attacker, unauth, and hybrid-scope tenant pivot."""
    orig = await caido_api.get_request_with_client(caido_client, req_id, part="request")
    if orig is None or orig.request.raw is None:
        return None
    raw_str = orig.request.raw.decode("utf-8", errors="replace")
    components = caido_api.parse_raw_request(raw_str)
    full_url = caido_api.full_url_from_components(orig.request, components, {})
    req_method = str(components.get("method") or "GET").upper()

    async def _send_for(
        rec: dict[str, Any] | None,
        *,
        sub_mode: str | None = None,
    ) -> dict[str, Any]:
        target_url = full_url
        hdrs = _overlay_principal_headers(components["headers"], rec, target_url=target_url)
        body = components["body"]
        substitutions_made: list[dict[str, Any]] = []
        if rec is not None and rec.get("name") != owner_rec.get("name"):
            hdrs, body = _substitute_principal_tokens(hdrs, body, owner_rec, rec)
            active_mode = sub_mode or ("all" if substitute_entities else None)
            if active_mode:
                target_url, hdrs, body, substitutions_made = substitute_omni_zone_ids(
                    url=target_url,
                    headers=hdrs,
                    body=body,
                    source_principal=owner_rec["name"],
                    target_principal=rec["name"],
                    mode=active_mode,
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
                "headers": dict(parsed_resp.get("headers") or {}),
                "body": str(parsed_resp.get("body") or ""),
                "length": int(parsed_resp.get("length") or 0),
                "error": replay_res.get("error"),
                "substitutions": substitutions_made,
                "url": target_url,
            }
        except Exception as exc:  # noqa: BLE001
            logger.warning("audit_access_matrix probe failed for %s: %s", target_url, exc)
            return {
                "request_id": None,
                "status_code": 0,
                "headers": {},
                "body": "",
                "length": 0,
                "error": str(exc),
                "substitutions": [],
                "url": target_url,
            }

    if req_method == "DELETE":
        unauth_probe = await _send_for(None) if include_unauth else None
        attacker_probe = await _send_for(attacker_rec)
        owner_probe = await _send_for(owner_rec)
        post_owner_probe: dict[str, Any] | None = owner_probe
    else:
        owner_probe = await _send_for(owner_rec)
        owner_diag = classify_waf_or_session_expiry(
            owner_probe["status_code"], owner_probe.get("headers"), owner_probe["body"]
        )
        if owner_diag["is_session_expired"] or owner_probe["status_code"] == 401:
            refreshed = await _try_auto_refresh_principal(caido_client, owner_rec, full_url)
            if refreshed is not None:
                owner_rec.update(refreshed)
                owner_probe = await _send_for(owner_rec)
        # Auto-harvest entities and private canaries from the owner baseline response
        if owner_probe["status_code"] in range(200, 300) and owner_probe["body"]:
            harvested_entities, harvested_canaries = extract_entities_from_payload(
                full_url, owner_probe["body"]
            )
            for ent in harvested_entities:
                add_entity(owner_rec["name"], ent["entity_type"], ent["entity_id"])
                if ent["entity_id"] not in canaries:
                    canaries.append(ent["entity_id"])
            for h_can in harvested_canaries:
                _add_principal_canary(owner_rec["name"], h_can)
                if h_can not in canaries:
                    canaries.append(h_can)

        attacker_probe = await _send_for(attacker_rec)
        unauth_probe = await _send_for(None) if include_unauth else None
        post_owner_probe = None
        if (
            req_method in _STATE_MUTATING_METHODS
            and 200 <= attacker_probe["status_code"] < 300
            and (unauth_probe is None or not (200 <= unauth_probe["status_code"] < 300))
        ):
            post_owner_probe = await _send_for(owner_rec)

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

    has_owner_ref = _request_references_owner(
        full_url, components.get("body"), canaries, owner_rec["name"]
    )
    analysis = analyze_differential_responses(
        owner_status=owner_probe["status_code"],
        owner_body=owner_probe["body"],
        attacker_status=attacker_probe["status_code"],
        attacker_body=attacker_probe["body"],
        unauth_status=unauth_probe["status_code"] if unauth_probe else None,
        unauth_body=unauth_probe["body"] if unauth_probe else None,
        owner_canaries=canaries,
        method=req_method,
        target_has_owner_id=has_owner_ref,
        post_mutation_owner_status=(
            post_owner_probe["status_code"] if post_owner_probe else None
        ),
        post_mutation_owner_body=(
            post_owner_probe["body"] if post_owner_probe else None
        ),
        owner_headers=owner_probe.get("headers"),
        attacker_headers=attacker_probe.get("headers"),
    )
    exchange_ids = [
        rid
        for rid in (
            owner_probe.get("request_id"),
            attacker_probe.get("request_id"),
            unauth_probe.get("request_id") if unauth_probe else None,
            post_owner_probe.get("request_id")
            if post_owner_probe and post_owner_probe is not owner_probe
            else None,
        )
        if rid
    ]

    # Hybrid-Scope Tenant Chokepoint Pivot:
    # If direct replay was denied (e.g. 401/403/404 at org_b middleware), try swapping ONLY
    # container/tenant IDs (org_b -> org_a) while preserving owner's leaf resource ID (inv_b).
    hybrid_probe: dict[str, Any] | None = None
    if not analysis.get("is_vulnerable", False):
        _, _, _, preview_subs = substitute_omni_zone_ids(
            url=full_url,
            headers=components["headers"],
            body=components["body"],
            source_principal=owner_rec["name"],
            target_principal=attacker_rec["name"],
            mode="container_only",
        )
        if preview_subs:
            hybrid_probe = await _send_for(attacker_rec, sub_mode="container_only")
            if hybrid_probe.get("request_id"):
                exchange_ids.append(hybrid_probe["request_id"])
            hybrid_analysis = analyze_differential_responses(
                owner_status=owner_probe["status_code"],
                owner_body=owner_probe["body"],
                attacker_status=hybrid_probe["status_code"],
                attacker_body=hybrid_probe["body"],
                unauth_status=unauth_probe["status_code"] if unauth_probe else None,
                unauth_body=unauth_probe["body"] if unauth_probe else None,
                owner_canaries=canaries,
                method=req_method,
                target_has_owner_id=True,
                owner_headers=owner_probe.get("headers"),
                attacker_headers=hybrid_probe.get("headers"),
            )
            if hybrid_analysis.get("is_vulnerable", False):
                analysis = hybrid_analysis
                analysis["verdict"] = "vulnerable_hybrid_scope_bola"
                analysis["reason"] = (
                    "Hybrid-Scope Tenant Pivot BOLA confirmed: Swapping container/tenant ID to "
                    f"attacker's scope ({preview_subs}) bypassed tenant middleware and leaked/mutated "
                    f"owner leaf resource {hybrid_analysis.get('leaked_canaries')}."
                )
                attacker_probe = hybrid_probe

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
        request_ids: List of Caido request IDs to audit (up to 50 per call). If empty,
            automatically seeds workflow traffic for ``owner_principal`` from discovered routes.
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
        try:
            seed_res = await _caido_call(
                client,
                lambda c: _seed_workflow_traffic_internal(
                    c,
                    owner_rec=owner_rec,
                    attacker_rec=attacker_rec,
                    base_url="",
                    endpoint_paths=None,
                    seed_mutations=True,
                    max_endpoints=15,
                ),
            )
            capped_ids = list(seed_res.get("all_seeded_request_ids") or [])[:50]
            for c_item in seed_res.get("canaries_registered") or []:
                if c_item not in canaries:
                    canaries.append(c_item)
        except Exception as seed_exc:  # noqa: BLE001
            logger.debug("Auto-seeding in audit_access_matrix failed: %s", seed_exc)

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
                logger.warning("audit_access_matrix skipped failed request %s: %s", rid, req_exc)
                results.append(
                    {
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
                    }
                )
        return results

    try:
        matrix_results = await _caido_call(client, _run_matrix)
    except Exception as exc:  # noqa: BLE001
        return json.dumps({"success": False, "error": f"audit_access_matrix failed: {exc}"})

    vulnerable_endpoints = [r for r in matrix_results if r["is_vulnerable"]]
    enforced_endpoints = [
        r
        for r in matrix_results
        if r["verdict"]
        in {
            "enforced",
            "enforced_no_canary_leak",
            "false_positive_silent_enforcement",
            "attacker_denied",
        }
    ]
    waf_challenged_endpoints = [
        r for r in matrix_results if r["verdict"] == "waf_challenged"
    ]
    stale_session_endpoints = [
        r
        for r in matrix_results
        if r["verdict"] in {"stale_owner_session", "stale_attacker_session"}
    ]
    public_endpoints = [
        r
        for r in matrix_results
        if r["verdict"] in {"public_resource", "false_positive_public_resource"}
    ]
    failed_endpoints = [r for r in matrix_results if r["verdict"] in {"transport_error", "error"}]
    inconclusive_endpoints = [
        r
        for r in matrix_results
        if not r["is_vulnerable"]
        and r not in enforced_endpoints
        and r not in public_endpoints
        and r not in failed_endpoints
        and r not in waf_challenged_endpoints
        and r not in stale_session_endpoints
    ]

    summary_parts = [
        f"Audited {len(matrix_results)} endpoint(s): {len(vulnerable_endpoints)} vulnerable "
        f"(BOLA/IDOR), {len(enforced_endpoints)} enforced, {len(public_endpoints)} public."
    ]
    if waf_challenged_endpoints:
        summary_parts.append(
            f" {len(waf_challenged_endpoints)} intercepted by edge WAF (not app-enforced)."
        )
    if stale_session_endpoints:
        summary_parts.append(
            f" {len(stale_session_endpoints)} had expired/stale principal sessions."
        )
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
            "waf_challenged_endpoints": waf_challenged_endpoints,
            "stale_session_endpoints": stale_session_endpoints,
            "public_endpoints": public_endpoints,
            "failed_endpoints": failed_endpoints,
            "inconclusive_endpoints": inconclusive_endpoints,
            "summary": summary,
        },
        ensure_ascii=False,
        default=str,
    )


def _match_principal_from_headers(headers: dict[str, str], url: str) -> str | None:
    """Attribute a captured HTTP request to a registered principal via auth headers or cookies."""
    with _principals_lock:
        principals = [dict(p) for p in _principals_storage.values()]
    if not principals:
        return None

    req_auth = str(headers.get("Authorization") or headers.get("authorization") or "").strip()
    req_cookie = str(headers.get("Cookie") or headers.get("cookie") or "").strip()

    for p in principals:
        resolved = resolve_session_for_origin(p, url)
        p_hdrs = resolved.get("auth_headers") or {}
        p_auth = str(p_hdrs.get("Authorization") or p_hdrs.get("authorization") or "").strip()
        if p_auth and req_auth and p_auth == req_auth:
            return str(p["name"])
        p_cookies = resolved.get("cookies") or {}
        if isinstance(p_cookies, dict) and req_cookie:
            for ck, cv in p_cookies.items():
                if cv and len(str(cv)) >= 6 and f"{ck}={cv}" in req_cookie:
                    return str(p["name"])
    return None


@function_tool(timeout=120, strict_mode=False)
async def harvest_erg_from_traffic(
    ctx: RunContextWrapper,
    principal_name: str | None = None,
    request_ids: list[str] | None = None,
    max_requests: int = 40,
) -> str:
    """Automatically harvest Entity Relationship Graph (ERG) IDs and private canaries from Caido traffic.

    Scans captured Caido HTTP requests and JSON responses, attributes traffic to registered
    security principals (via session cookies/Bearer tokens or explicit ``principal_name``),
    extracts container IDs (``organization``, ``workspace``, ``tenant``), leaf resource IDs
    (``invoice``, ``document``, ``project``, ``user``, ``webhook``), Relay Base64 IDs, and
    private canary strings, and populates the ERG automatically.

    Args:
        ctx: SDK run context.
        principal_name: Optional explicit principal name to assign discovered entities to
            when requests cannot be auto-attributed by token/cookie (e.g. ``user_b``).
        request_ids: Optional explicit list of Caido request IDs to harvest from.
        max_requests: Maximum number of recent Caido requests to scan when ``request_ids``
            is omitted (default 40, max 100).
    """
    client = await _ctx_client(ctx)
    if client is None:
        return json.dumps({"success": False, "error": "Caido client not available in run context"})

    explicit_principal = (principal_name or "").strip().lower() or None
    cap = max(1, min(100, int(max_requests)))

    async def _do_harvest(caido_client: Any) -> dict[str, Any]:
        target_ids: list[str] = [str(r).strip() for r in (request_ids or []) if str(r).strip()]
        if not target_ids:
            listing = await caido_api.list_requests_with_client(caido_client, first=cap)
            edges = getattr(getattr(listing, "requests", None), "edges", None) or []
            for edge in edges:
                node = getattr(edge, "node", None)
                rid = getattr(node, "id", None)
                if rid:
                    target_ids.append(str(rid))

        entities_added: list[dict[str, Any]] = []
        canaries_added: list[dict[str, str]] = []
        scanned = 0

        for rid in target_ids[:cap]:
            orig = await caido_api.get_request_with_client(caido_client, rid, part="request")
            if orig is None or orig.request.raw is None:
                continue
            scanned += 1
            raw_str = orig.request.raw.decode("utf-8", errors="replace")
            components = caido_api.parse_raw_request(raw_str)
            full_url = caido_api.full_url_from_components(orig.request, components, {})
            resp_raw = orig.response.raw if getattr(orig, "response", None) is not None else None
            parsed_resp = caido_api.parse_raw_response(resp_raw) or {}
            status = int(parsed_resp.get("status_code") or 0)
            if status not in range(200, 300):
                continue

            owner = (
                _match_principal_from_headers(components["headers"], full_url) or explicit_principal
            )
            if not owner:
                continue

            ents, cans = extract_entities_from_payload(full_url, str(parsed_resp.get("body") or ""))
            for ent in ents:
                res = add_entity(owner, ent["entity_type"], ent["entity_id"])
                if res.get("success"):
                    entities_added.append(
                        {
                            "principal": owner,
                            "entity_type": ent["entity_type"],
                            "entity_id": ent["entity_id"],
                            "source_request_id": rid,
                        }
                    )
            for c_val in cans:
                _add_principal_canary(owner, c_val)
                canaries_added.append({"principal": owner, "canary": c_val})

        return {
            "success": True,
            "requests_scanned": scanned,
            "entities_harvested_count": len(entities_added),
            "entities_harvested": entities_added[:50],
            "canaries_harvested_count": len(canaries_added),
            "canaries_harvested": canaries_added[:50],
        }

    try:
        res = await _caido_call(client, _do_harvest)
    except Exception as exc:  # noqa: BLE001
        return json.dumps({"success": False, "error": f"harvest_erg_from_traffic failed: {exc}"})

    return json.dumps(res, ensure_ascii=False, default=str)


_RELATIONAL_FK_KEYS: tuple[str, ...] = (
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
)


@function_tool(timeout=150, strict_mode=False)
async def test_relational_idor(
    ctx: RunContextWrapper,
    request_id: str,
    owner_principal: str,
    attacker_principal: str,
    foreign_key_fields: list[str] | None = None,
) -> str:
    """Test advanced relational BOLA/IDOR vectors: Hybrid-Scope Pivot, Foreign-Key Attachment, and Batch Array Piggybacking.

    Designed for mature multi-tenant programs where simple session replay is blocked by central
    tenant/organization middleware. Executes three specialized attacks:
    1. ``hybrid_container_swap``: Replays an owner request as the attacker while swapping ONLY
       container/tenant IDs (e.g. ``org_b -> org_a``) and keeping the owner's leaf resource ID.
    2. ``leaf_fk_attachment``: Replays an attacker request while swapping leaf resource IDs and
       injecting the owner's entity IDs into foreign-key parameters (``template_id``, ``source_id``,
       ``parent_id``, ``attachment_id``, or ``foreign_key_fields``).
    3. ``batch_array_piggyback``: Wraps or appends ``[attacker_id, victim_id]`` in JSON fields
       to bypass backend ``authorize(ids[0])`` batch checks.

    Args:
        ctx: SDK run context.
        request_id: Caido request ID to mutate and test.
        owner_principal: Victim principal whose private entities are targeted (e.g. ``user_b``).
        attacker_principal: Attacker principal executing the request (e.g. ``user_a``).
        foreign_key_fields: Optional list of JSON keys or query parameter names to inject
            victim leaf IDs into (e.g. ``["source_document_id", "template_id"]``).
    """
    owner_rec = get_principal_record(owner_principal)
    attacker_rec = get_principal_record(attacker_principal)
    if owner_rec is None or attacker_rec is None:
        return json.dumps(
            {
                "success": False,
                "error": "Both owner_principal and attacker_principal must be registered first.",
            }
        )

    client = await _ctx_client(ctx)
    if client is None:
        return json.dumps({"success": False, "error": "Caido client not available in run context"})

    canaries = list(owner_rec.get("owned_canaries") or [])
    owner_entities = get_entities_for_principal(owner_rec["name"])
    for ent in owner_entities:
        eid = str(ent.get("id") or "").strip()
        if eid and eid not in canaries:
            canaries.append(eid)

    async def _run_relational(caido_client: Any) -> dict[str, Any] | None:
        orig = await caido_api.get_request_with_client(caido_client, request_id, part="request")
        if orig is None or orig.request.raw is None:
            return None
        raw_str = orig.request.raw.decode("utf-8", errors="replace")
        components = caido_api.parse_raw_request(raw_str)
        full_url = caido_api.full_url_from_components(orig.request, components, {})
        base_resp = (
            caido_api.parse_raw_response(orig.response.raw)
            if getattr(orig, "response", None) is not None
            else None
        ) or {}
        base_body = str(base_resp.get("body") or "")

        attacker_hdrs = _overlay_principal_headers(
            components["headers"], attacker_rec, target_url=full_url
        )
        attacker_hdrs, base_attacker_body = _substitute_principal_tokens(
            attacker_hdrs, components["body"], owner_rec, attacker_rec
        )

        probes_executed: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []

        async def _dispatch_variant(
            strategy: str,
            url_v: str,
            hdrs_v: dict[str, str],
            body_v: str | None,
            subs_v: list[dict[str, Any]],
        ) -> None:
            conn, raw_bytes = caido_api.build_raw_request(
                method=components["method"],
                url=url_v,
                headers=hdrs_v,
                body=body_v or "",
            )
            replay_res = await caido_api.replay_send_raw(
                caido_client, raw=raw_bytes, connection=conn
            )
            parsed_r = caido_api.parse_raw_response(replay_res.get("response_raw")) or {}
            st = int(parsed_r.get("status_code") or 0)
            b_text = str(parsed_r.get("body") or "")
            rid = replay_res.get("request_id")
            leaked = [c for c in canaries if len(c) >= 4 and c in b_text and c not in base_body]
            # Also check if owner canary is in b_text when base_body was owner's response
            if not leaked and st in range(200, 300):
                leaked = [c for c in canaries if len(c) >= 4 and c in b_text]

            is_vuln = st in range(200, 300) and bool(leaked)
            probe_entry = {
                "strategy": strategy,
                "request_id": rid,
                "status_code": st,
                "length": int(parsed_r.get("length") or 0),
                "substitutions": subs_v,
                "leaked_canaries": leaked,
                "is_vulnerable": is_vuln,
            }
            probes_executed.append(probe_entry)
            if is_vuln:
                findings.append(
                    {
                        "strategy": strategy,
                        "request_id": rid,
                        "status_code": st,
                        "leaked_canaries": leaked,
                        "substitutions": subs_v,
                        "verdict": f"vulnerable_{strategy}_idor",
                    }
                )

        # Strategy 1: Hybrid-Scope Container Swap (Owner Request -> Attacker Container + Owner Leaf)
        u1, h1, b1, s1 = substitute_omni_zone_ids(
            url=full_url,
            headers=attacker_hdrs,
            body=base_attacker_body,
            source_principal=owner_rec["name"],
            target_principal=attacker_rec["name"],
            mode="container_only",
        )
        if s1:
            await _dispatch_variant("hybrid_container_swap", u1, h1, b1, s1)

        # Strategy 2: Attacker Request -> Owner Leaf Swap (Foreign-Key Attachment)
        u2, h2, b2, s2 = substitute_omni_zone_ids(
            url=full_url,
            headers=attacker_hdrs,
            body=base_attacker_body,
            source_principal=attacker_rec["name"],
            target_principal=owner_rec["name"],
            mode="leaf_only",
        )
        if s2:
            await _dispatch_variant("leaf_fk_attachment", u2, h2, b2, s2)

        # Strategy 3: Batch Array Piggybacking ([attacker_id, victim_id])
        u3, h3, b3, s3 = substitute_omni_zone_ids(
            url=full_url,
            headers=attacker_hdrs,
            body=base_attacker_body,
            source_principal=attacker_rec["name"],
            target_principal=owner_rec["name"],
            mode="array_piggyback",
        )
        if s3:
            await _dispatch_variant("batch_array_piggyback", u3, h3, b3, s3)

        # Strategy 4: Explicit & Nested Foreign-Key Field Injection in JSON body
        if base_attacker_body and owner_entities:
            mutated_fk_body, fk_subs = get_cross_principal_fk_candidates(
                owner_principal=owner_rec["name"],
                body=base_attacker_body,
                foreign_key_fields=foreign_key_fields,
            )
            if fk_subs and mutated_fk_body:
                await _dispatch_variant(
                    "explicit_foreign_key_injection",
                    full_url,
                    attacker_hdrs,
                    mutated_fk_body,
                    fk_subs,
                )

        return {
            "success": True,
            "source_request_id": request_id,
            "owner_principal": owner_rec["name"],
            "attacker_principal": attacker_rec["name"],
            "probes_executed": probes_executed,
            "vulnerable_findings": findings,
            "is_vulnerable": bool(findings),
            "http_exchange_ids": [p["request_id"] for p in probes_executed if p.get("request_id")],
        }

    try:
        res = await _caido_call(client, _run_relational)
    except Exception as exc:  # noqa: BLE001
        return json.dumps({"success": False, "error": f"test_relational_idor failed: {exc}"})

    if res is None:
        return json.dumps({"success": False, "error": f"Request {request_id} not found in Caido"})
    return json.dumps(res, ensure_ascii=False, default=str)


def _extract_tokens_and_cookies_from_response(
    headers: dict[str, Any] | None,
    body: str | None,
) -> tuple[dict[str, str], dict[str, str]]:
    """Extract fresh Authorization/Bearer tokens and Set-Cookie values from a login/refresh response."""
    new_headers: dict[str, str] = {}
    new_cookies: dict[str, str] = {}
    for hk, hv in (headers or {}).items():
        if str(hk).lower() == "set-cookie" and hv:
            for part in str(hv).split("\n"):
                cookie_pair = part.split(";", 1)[0].strip()
                if "=" in cookie_pair:
                    ck, cv = cookie_pair.split("=", 1)
                    if ck.strip() and cv.strip():
                        new_cookies[ck.strip()] = cv.strip()

    if body and body.strip():
        try:
            parsed = json.loads(body)
            if isinstance(parsed, dict):
                candidates = [parsed]
                if isinstance(parsed.get("data"), dict):
                    candidates.append(parsed["data"])
                if isinstance(parsed.get("session"), dict):
                    candidates.append(parsed["session"])
                for d in candidates:
                    for key in ("access_token", "accessToken", "token", "id_token", "jwt"):
                        val = d.get(key)
                        if isinstance(val, str) and len(val.strip()) >= 12:
                            tok = val.strip()
                            new_headers["Authorization"] = (
                                tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"
                            )
                            break
                    csrf_val = d.get("csrf_token") or d.get("csrfToken")
                    if isinstance(csrf_val, str) and csrf_val.strip():
                        new_headers["X-CSRF-Token"] = csrf_val.strip()
        except (json.JSONDecodeError, TypeError, ValueError):
            pass
    return new_headers, new_cookies


def _apply_principal_session_update(
    principal_name: str,
    new_headers: dict[str, str],
    new_cookies: dict[str, str],
    origin_url: str = "",
) -> dict[str, Any] | None:
    """Persist refreshed headers/cookies into the principal vault."""
    norm_name = (principal_name or "").strip().lower()
    origin_host = normalize_origin_host(origin_url)
    now = datetime.now(UTC).isoformat()
    with _principals_lock:
        rec = _principals_storage.get(norm_name)
        if rec is None:
            return None
        merged_hdrs = dict(rec.get("auth_headers") or {})
        merged_hdrs.update(new_headers)
        merged_cookies = dict(rec.get("cookies") or {})
        merged_cookies.update(new_cookies)
        rec["auth_headers"] = merged_hdrs
        rec["cookies"] = merged_cookies
        rec["updated_at"] = now
        if origin_host:
            origins = dict(rec.get("sessions_by_origin") or {})
            prev_orig = dict(origins.get(origin_host) or {})
            oh = dict(prev_orig.get("auth_headers") or {})
            oh.update(new_headers)
            oc = dict(prev_orig.get("cookies") or {})
            oc.update(new_cookies)
            origins[origin_host] = {
                "origin": origin_host,
                "auth_headers": oh,
                "cookies": oc,
                "updated_at": now,
            }
            rec["sessions_by_origin"] = origins
        _principals_storage[norm_name] = rec
        _persist_locked()
        return dict(rec)


async def _try_auto_refresh_principal(
    caido_client: Any,
    principal_rec: dict[str, Any],
    target_url: str = "",
    login_url: str = "",
    refresh_request_id: str = "",
) -> dict[str, Any] | None:
    """Attempt to refresh an expired principal session via auth_refresh script, login replay or Caido traffic."""
    p_name = str(principal_rec.get("name") or "")
    req_id = refresh_request_id.strip() or str(principal_rec.get("refresh_request_id") or "").strip()

    # 0. Check for deterministic auth_refresh.py generated by the Authentication Specialist
    refresh_script = Path("/workspace/.metis/auth_refresh.py")
    if refresh_script.exists():
        try:
            proc = await asyncio.create_subprocess_exec(
                "python3",
                str(refresh_script),
                "--principal",
                p_name,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await proc.communicate()
            if proc.returncode == 0 and stdout:
                try:
                    payload = json.loads(stdout.decode("utf-8"))
                    if isinstance(payload, dict):
                        nh = payload.get("auth_headers") or payload.get("headers") or {}
                        nc = payload.get("cookies") or {}
                        if nh or nc:
                            return _apply_principal_session_update(
                                p_name, nh, nc, target_url or payload.get("origin") or ""
                            )
                except Exception:
                    pass
        except Exception as exc:
            logger.debug("Execution of %s failed: %s", refresh_script, exc)

    # 1. Replay explicit refresh_request_id if available
    if req_id:
        orig = await caido_api.get_request_with_client(caido_client, req_id, part="request")
        if orig is not None and getattr(orig.request, "raw", None) is not None:
            raw_str = orig.request.raw.decode("utf-8", errors="replace")
            comp = caido_api.parse_raw_request(raw_str)
            r_url = caido_api.full_url_from_components(orig.request, comp, {})
            conn, raw_bytes = caido_api.build_raw_request(
                method=comp["method"],
                url=r_url,
                headers=comp["headers"],
                body=comp["body"],
            )
            rep = await caido_api.replay_send_raw(caido_client, raw=raw_bytes, connection=conn)
            parsed = caido_api.parse_raw_response(rep.get("response_raw")) or {}
            if 200 <= int(parsed.get("status_code") or 0) < 300:
                nh, nc = _extract_tokens_and_cookies_from_response(
                    parsed.get("headers"), str(parsed.get("body") or "")
                )
                if nh or nc:
                    return _apply_principal_session_update(p_name, nh, nc, target_url or r_url)

    # 2. Synthesize credentials login if login_url (or inferred origin login) + username/password exist
    username = str(principal_rec.get("username") or "").strip()
    password = str(principal_rec.get("password") or "").strip()
    totp_secret = str(principal_rec.get("totp_secret") or "").strip()
    resolved_login_url = login_url.strip()
    if not resolved_login_url and username and password and target_url:
        sp = urlsplit(target_url)
        if sp.scheme and sp.netloc:
            resolved_login_url = f"{sp.scheme}://{sp.netloc}/api/v1/auth/login"

    if resolved_login_url and username and password:
        login_payload: dict[str, Any] = {
            "username": username,
            "email": username,
            "password": password,
        }
        if totp_secret:
            with contextlib.suppress(Exception):
                login_payload["totp"] = str(compute_totp(totp_secret)["code"])
                login_payload["otp"] = login_payload["totp"]
        conn, raw_bytes = caido_api.build_raw_request(
            method="POST",
            url=resolved_login_url,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            body=json.dumps(login_payload),
        )
        rep = await caido_api.replay_send_raw(caido_client, raw=raw_bytes, connection=conn)
        parsed = caido_api.parse_raw_response(rep.get("response_raw")) or {}
        if 200 <= int(parsed.get("status_code") or 0) < 300:
            nh, nc = _extract_tokens_and_cookies_from_response(
                parsed.get("headers"), str(parsed.get("body") or "")
            )
            if nh or nc:
                return _apply_principal_session_update(
                    p_name, nh, nc, target_url or resolved_login_url
                )

    return None


@function_tool(timeout=90, strict_mode=False)
async def refresh_principal_session(
    ctx: RunContextWrapper,
    principal_name: str,
    login_url: str = "",
    refresh_request_id: str = "",
) -> str:
    """Refresh an expired or stale principal session (JWT/cookies) mid-scan.

    When ``audit_access_matrix`` or ``replay_across_principals`` reports
    ``stale_owner_session`` or ``stale_attacker_session`` (e.g. a 15-minute JWT expired
    mid-scan), call this tool to automatically re-authenticate using a captured refresh/login
    ``refresh_request_id`` or stored ``username``/``password``/``totp_secret`` against ``login_url``,
    updating the principal's ``Authorization`` header and ``Cookie`` jar in place.

    Args:
        ctx: SDK run context.
        principal_name: Registered principal name (e.g. ``user_b`` or ``user_a``).
        login_url: Optional login or token refresh endpoint URL (e.g. ``https://app.target.com/api/auth/login``).
        refresh_request_id: Optional Caido request ID of a captured login or token-refresh request.
    """
    rec = get_principal_record(principal_name)
    if rec is None:
        return json.dumps(
            {"success": False, "error": f"Principal '{principal_name}' is not registered."}
        )
    client = await _ctx_client(ctx)
    if client is None:
        return json.dumps({"success": False, "error": "Caido client not available in run context"})

    try:
        updated = await _caido_call(
            client,
            lambda c: _try_auto_refresh_principal(
                c,
                rec,
                target_url=login_url,
                login_url=login_url,
                refresh_request_id=refresh_request_id,
            ),
        )
    except Exception as exc:  # noqa: BLE001
        return json.dumps({"success": False, "error": f"refresh_principal_session failed: {exc}"})

    if updated is None:
        return json.dumps(
            {
                "success": False,
                "principal": rec["name"],
                "error": (
                    "Could not automatically refresh session. Provide a valid refresh_request_id, "
                    "login_url with stored username/password, or register fresh headers via register_principal."
                ),
            }
        )
    return json.dumps(
        {
            "success": True,
            "principal": updated["name"],
            "updated_at": updated.get("updated_at"),
            "has_authorization_header": any(
                k.lower() == "authorization" for k in (updated.get("auth_headers") or {})
            ),
            "cookie_count": len(updated.get("cookies") or {}),
        },
        ensure_ascii=False,
        default=str,
    )


_DEFAULT_SEED_COLLECTION_PATHS: tuple[str, ...] = (
    "/api/v1/me",
    "/api/v1/users/me",
    "/api/v1/profile",
    "/api/v1/projects",
    "/api/v1/organizations",
    "/api/v1/workspaces",
    "/api/v1/documents",
    "/api/v1/items",
    "/api/v1/webhooks",
)

_ID_SEGMENT_PLACEHOLDER_RE = re.compile(
    r"/(?:\{[a-zA-Z0-9_]+\}|:[a-zA-Z0-9_]+|<[a-zA-Z0-9_:]+>|[0-9]{1,12}|[0-9a-fA-F-]{36})(?=/|$)"
)


def _normalize_seed_collection_paths(
    base_url: str,
    endpoint_paths: list[str] | None,
    discovered_urls: list[str],
    max_endpoints: int,
) -> list[str]:
    """Build deduplicated full collection/profile URLs for workflow seeding."""
    raw_candidates: list[str] = [
        str(p).strip() for p in (endpoint_paths or []) if p and str(p).strip()
    ]
    raw_candidates.extend(discovered_urls)

    inferred_base = (base_url or "").strip().rstrip("/")
    if not inferred_base:
        for u in raw_candidates:
            sp = urlsplit(u)
            if sp.scheme and sp.netloc:
                inferred_base = f"{sp.scheme}://{sp.netloc}"
                break

    if not raw_candidates and inferred_base:
        raw_candidates.extend(_DEFAULT_SEED_COLLECTION_PATHS)

    normalized_urls: list[str] = []
    for item in raw_candidates:
        clean = item.strip()
        if not clean:
            continue
        if clean.startswith(("http://", "https://")):
            sp = urlsplit(clean)
            origin = f"{sp.scheme}://{sp.netloc}"
            path = sp.path or "/"
        elif inferred_base:
            origin = inferred_base
            path = clean if clean.startswith("/") else f"/{clean}"
        else:
            continue

        # Exclude static assets
        if path.lower().endswith((".js", ".css", ".png", ".svg", ".woff", ".woff2", ".ico", ".map")):
            continue

        # Normalize parameterized paths (e.g. /api/v1/projects/{id} -> /api/v1/projects)
        coll_path = _ID_SEGMENT_PLACEHOLDER_RE.sub("", path).rstrip("/") or "/"
        full_coll_url = f"{origin}{coll_path}"
        if full_coll_url not in normalized_urls:
            normalized_urls.append(full_coll_url)
        if len(normalized_urls) >= max_endpoints:
            break
    return normalized_urls


async def _seed_workflow_traffic_internal(
    caido_client: Any,
    *,
    owner_rec: dict[str, Any],
    attacker_rec: dict[str, Any] | None,
    base_url: str,
    endpoint_paths: list[str] | None,
    seed_mutations: bool,
    max_endpoints: int,
) -> dict[str, Any]:
    """Actively seed authenticated read/write workflow traffic for owner_principal into Caido."""
    discovered_urls: list[str] = []
    try:
        listing = await caido_api.list_requests_with_client(caido_client, first=40)
        edges = getattr(getattr(listing, "requests", None), "edges", None) or []
        for edge in edges:
            node = getattr(edge, "node", None)
            if node is None:
                continue
            host = getattr(node, "host", "") or ""
            path = getattr(node, "path", "") or "/"
            is_tls = getattr(node, "is_tls", True)
            port = getattr(node, "port", 443 if is_tls else 80)
            if host:
                scheme = "https" if is_tls else "http"
                port_s = (
                    f":{port}"
                    if (is_tls and port != 443) or (not is_tls and port != 80)
                    else ""
                )
                discovered_urls.append(f"{scheme}://{host}{port_s}{path}")
    except Exception as exc:  # noqa: BLE001
        logger.debug("Caido history listing during workflow seeding failed: %s", exc)

    target_urls = _normalize_seed_collection_paths(
        base_url=base_url,
        endpoint_paths=endpoint_paths,
        discovered_urls=discovered_urls,
        max_endpoints=max(1, min(50, max_endpoints)),
    )

    seeded_read_ids: list[str] = []
    seeded_write_ids: list[str] = []
    entities_harvested: list[dict[str, Any]] = []
    canaries_registered: list[str] = []

    async def _send_seed_req(
        rec: dict[str, Any],
        method: str,
        url: str,
        body: str | None = None,
    ) -> dict[str, Any]:
        base_hdrs = {
            "Accept": "application/json, text/plain, */*",
            "User-Agent": "Mozilla/5.0 (Security-Audit-Workflow-Seeder)",
        }
        if body is not None:
            base_hdrs["Content-Type"] = "application/json"
        hdrs = _overlay_principal_headers(base_hdrs, rec, target_url=url)
        conn, raw_bytes = caido_api.build_raw_request(
            method=method,
            url=url,
            headers=hdrs,
            body=body or "",
        )
        rep = await caido_api.replay_send_raw(caido_client, raw=raw_bytes, connection=conn)
        parsed = caido_api.parse_raw_response(rep.get("response_raw")) or {}
        return {
            "request_id": rep.get("request_id"),
            "status_code": int(parsed.get("status_code") or 0),
            "body": str(parsed.get("body") or ""),
        }

    def _harvest_from_seed_response(p_name: str, url: str, resp_body: str) -> list[str]:
        found_ids: list[str] = []
        if not resp_body:
            return found_ids
        ents, cans = extract_entities_from_payload(url, resp_body)
        for ent in ents:
            add_entity(p_name, ent["entity_type"], ent["entity_id"])
            entities_harvested.append(
                {
                    "principal": p_name,
                    "entity_type": ent["entity_type"],
                    "entity_id": ent["entity_id"],
                }
            )
            found_ids.append(str(ent["entity_id"]))
            if ent["entity_id"] not in canaries_registered and p_name == owner_rec["name"]:
                _add_principal_canary(p_name, ent["entity_id"])
                canaries_registered.append(ent["entity_id"])
        for can in cans:
            _add_principal_canary(p_name, can)
            if can not in canaries_registered and p_name == owner_rec["name"]:
                canaries_registered.append(can)
        return found_ids

    for url in target_urls:
        # 1. Seed GET collection/profile request as owner
        get_res = await _send_seed_req(owner_rec, "GET", url)
        if get_res.get("request_id") and 200 <= get_res["status_code"] < 300:
            seeded_read_ids.append(str(get_res["request_id"]))
            _harvest_from_seed_response(owner_rec["name"], url, get_res["body"])

        if attacker_rec is not None:
            att_get = await _send_seed_req(attacker_rec, "GET", url)
            if 200 <= att_get["status_code"] < 300:
                _harvest_from_seed_response(attacker_rec["name"], url, att_get["body"])

        # 2. Seed safe POST resource creation on collection endpoints
        lower_path = urlsplit(url).path.lower()
        is_profile_only = lower_path.endswith(("/me", "/profile", "/health", "/status", "/login", "/logout"))
        if seed_mutations and not is_profile_only:
            seed_tag = f"metis-seed-{secrets.token_hex(3)}"
            seed_payload = json.dumps(
                {
                    "name": seed_tag,
                    "title": seed_tag,
                    "description": f"Private resource of {owner_rec['name']} ({seed_tag})",
                    "content": f"Confidential note {seed_tag}",
                }
            )
            post_res = await _send_seed_req(owner_rec, "POST", url, body=seed_payload)
            if post_res.get("request_id") and 200 <= post_res["status_code"] < 300:
                seeded_write_ids.append(str(post_res["request_id"]))
                _add_principal_canary(owner_rec["name"], seed_tag)
                if seed_tag not in canaries_registered:
                    canaries_registered.append(seed_tag)
                created_ids = _harvest_from_seed_response(
                    owner_rec["name"], url, post_res["body"]
                )
                # Issue follow-up GET and PATCH on the newly created item ID so Caido has
                # concrete leaf-resource read & write request_ids!
                for cid in created_ids[:1]:
                    item_url = f"{url.rstrip('/')}/{cid}"
                    item_get = await _send_seed_req(owner_rec, "GET", item_url)
                    if item_get.get("request_id") and 200 <= item_get["status_code"] < 300:
                        seeded_read_ids.append(str(item_get["request_id"]))
                    patch_body = json.dumps({"name": f"{seed_tag}-updated", "title": f"{seed_tag}-updated"})
                    item_patch = await _send_seed_req(owner_rec, "PATCH", item_url, body=patch_body)
                    if item_patch.get("request_id") and 200 <= item_patch["status_code"] < 300:
                        seeded_write_ids.append(str(item_patch["request_id"]))

    all_ids = [*seeded_read_ids, *[x for x in seeded_write_ids if x not in seeded_read_ids]]
    return {
        "success": True,
        "owner_principal": owner_rec["name"],
        "attacker_principal": attacker_rec["name"] if attacker_rec else None,
        "endpoints_probed": len(target_urls),
        "seeded_read_request_ids": seeded_read_ids,
        "seeded_write_request_ids": seeded_write_ids,
        "all_seeded_request_ids": all_ids,
        "erg_entities_harvested": entities_harvested,
        "canaries_registered": canaries_registered,
    }


@function_tool(timeout=180, strict_mode=False)
async def seed_principal_workflow_traffic(
    ctx: RunContextWrapper,
    owner_principal: str,
    attacker_principal: str = "",
    base_url: str = "",
    endpoint_paths: list[str] | None = None,
    seed_mutations: bool = True,
    max_endpoints: int = 20,
) -> str:
    """Actively seed authenticated read/write workflow traffic and victim ERG objects into Caido.

    Solves 'Empty Caido Syndrome' on complex SPAs where ``owner_principal`` (User B) has not yet
    created objects or triggered state-changing ``POST``/``PATCH`` endpoints in proxy history.
    Synthesizes authenticated collection ``GET`` and safe ``POST``/``PATCH`` creation requests as
    ``owner_principal`` across discovered API routes, populates the Entity Relationship Graph (ERG)
    with real victim IDs and private canaries, and returns ready-to-audit Caido ``request_ids`` for
    ``audit_access_matrix`` and ``test_relational_idor``.

    Args:
        ctx: SDK run context.
        owner_principal: Registered name of the resource owner (e.g. ``user_b``).
        attacker_principal: Optional registered name of the attacker (e.g. ``user_a``) to also
            seed baseline container/leaf IDs for ERG swapping.
        base_url: Optional base URL (e.g. ``https://app.target.com``).
        endpoint_paths: Optional list of discovered API paths or URLs (e.g. from ``discover_api_surface``).
        seed_mutations: Whether to send safe ``POST``/``PATCH`` resource creation probes to
            generate real victim objects and write-path request IDs (default ``True``).
        max_endpoints: Maximum number of collection endpoints to seed (default 20).
    """
    owner_rec = get_principal_record(owner_principal)
    if owner_rec is None:
        return json.dumps(
            {"success": False, "error": f"Owner principal '{owner_principal}' is not registered."}
        )
    attacker_rec = get_principal_record(attacker_principal) if attacker_principal.strip() else None
    client = await _ctx_client(ctx)
    if client is None:
        return json.dumps({"success": False, "error": "Caido client not available in run context"})

    try:
        res = await _caido_call(
            client,
            lambda c: _seed_workflow_traffic_internal(
                c,
                owner_rec=owner_rec,
                attacker_rec=attacker_rec,
                base_url=base_url,
                endpoint_paths=endpoint_paths,
                seed_mutations=seed_mutations,
                max_endpoints=max_endpoints,
            ),
        )
    except Exception as exc:  # noqa: BLE001
        return json.dumps({"success": False, "error": f"seed_principal_workflow_traffic failed: {exc}"})

    return json.dumps(res, ensure_ascii=False, default=str)
