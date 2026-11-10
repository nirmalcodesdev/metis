"""Interactive Tri-Profile Browser Gateway, Harvester, and Session Keep-Alive.

Provides multi-profile browser management for differential authorization testing
(Owner User A, Attacker User B, ATO Testbed User C, and Unauthenticated Baseline). Supports:
1. Isolated browser profile directories (/workspace/.metis/profiles/{user_a,user_b,user_c,unauth}).
2. Automated harvesting of HttpOnly cookies, localStorage/sessionStorage JWTs,
   anti-CSRF tokens, and identity canaries (UUIDs, user IDs, emails, org IDs).
3. Registration of harvested principals into Metis's Principal Registry.
4. Background session keep-alive to prevent short-lived token expiration mid-scan.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx


logger = logging.getLogger(__name__)

DEFAULT_NOVNC_PORT = 6080
DEFAULT_KEEPALIVE_INTERVAL = 180  # 3 minutes

# Common claim and payload keys that hold identifier canaries
_CANARY_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "user_id",
        "userid",
        "sub",
        "email",
        "username",
        "user_name",
        "account_id",
        "accountid",
        "tenant_id",
        "tenantid",
        "org_id",
        "orgid",
        "organization_id",
        "uuid",
    }
)


@dataclass
class HarvestedSession:
    """Represents an extracted authentication session for a security principal."""

    name: str
    role: str
    cookies: dict[str, str] = field(default_factory=dict)
    auth_headers: dict[str, str] = field(default_factory=dict)
    origin: str | None = None
    tenant_id: str | None = None
    csrf_token: str | None = None
    username: str | None = None
    owned_canaries: list[str] = field(default_factory=list)
    notes: str | None = None

    def to_principal_args(self) -> dict[str, Any]:
        """Convert into arguments compatible with ``add_principal``."""
        return {
            "name": self.name,
            "role": self.role,
            "tenant_id": self.tenant_id,
            "csrf_token": self.csrf_token,
            "origin": self.origin,
            "auth_headers": self.auth_headers or None,
            "cookies": self.cookies or None,
            "username": self.username,
            "owned_canaries": self.owned_canaries or None,
            "notes": self.notes,
        }


def extract_jwt_claims_and_canaries(token: str) -> tuple[dict[str, Any], list[str]]:
    """Safely decode an unverified JWT payload to extract claims and identifier canaries.

    Args:
        token: Raw JWT string (or Bearer token string).

    Returns:
        Tuple of (claims_dict, list_of_canary_strings).
    """
    clean_token = token.strip()
    if clean_token.lower().startswith("bearer "):
        clean_token = clean_token[7:].strip()

    parts = clean_token.split(".")
    if len(parts) != 3:
        return {}, []

    payload_b64 = parts[1]
    rem = len(payload_b64) % 4
    if rem > 0:
        payload_b64 += "=" * (4 - rem)

    try:
        decoded_bytes = base64.urlsafe_b64decode(payload_b64)
        claims = json.loads(decoded_bytes.decode("utf-8", errors="replace"))
        if not isinstance(claims, dict):
            return {}, []
    except (ValueError, json.JSONDecodeError) as exc:
        logger.debug("Failed to decode JWT payload: %s", exc)
        return {}, []

    canaries: list[str] = []
    for k, v in claims.items():
        if k.lower() in _CANARY_KEYS and v is not None:
            str_v = str(v).strip()
            if str_v and str_v not in canaries and len(str_v) < 120:
                canaries.append(str_v)

    return claims, canaries


def _parse_cookies_list(raw_cookies: Any) -> dict[str, str]:
    cookies: dict[str, str] = {}
    if not isinstance(raw_cookies, list):
        return cookies
    for c in raw_cookies:
        if isinstance(c, dict) and "name" in c and "value" in c:
            c_name = str(c["name"]).strip()
            c_val = str(c["value"]).strip()
            if c_name:
                cookies[c_name] = c_val
    return cookies


def _parse_origins_storage(raw_origins: Any) -> tuple[dict[str, str], list[str]]:
    local_storage: dict[str, str] = {}
    canaries: list[str] = []
    if not isinstance(raw_origins, list):
        return local_storage, canaries

    for o in raw_origins:
        if not isinstance(o, dict):
            continue
        ls = o.get("localStorage")
        if not isinstance(ls, list):
            continue
        for item in ls:
            if isinstance(item, dict) and "name" in item and "value" in item:
                k = str(item["name"]).strip()
                v = str(item["value"]).strip()
                if not k:
                    continue
                local_storage[k] = v
                if v.startswith("ey") and "." in v:
                    _, jwt_canaries = extract_jwt_claims_and_canaries(v)
                    for can in jwt_canaries:
                        if can not in canaries:
                            canaries.append(can)
                if k.lower() in _CANARY_KEYS and v not in canaries and len(v) < 120:
                    canaries.append(v)
    return local_storage, canaries


def parse_browser_storage_state(
    state_data: dict[str, Any] | str,
) -> tuple[dict[str, str], dict[str, str], list[str]]:
    """Parse a browser storage state file (e.g. from agent-browser state save).

    Args:
        state_data: Dictionary or JSON string representing browser state.

    Returns:
        Tuple of (cookies_map, local_storage_map, canaries_list).
    """
    if isinstance(state_data, str):
        try:
            raw = json.loads(state_data)
        except json.JSONDecodeError:
            return {}, {}, []
    else:
        raw = state_data

    cookies = _parse_cookies_list(raw.get("cookies"))
    local_storage, canaries = _parse_origins_storage(raw.get("origins"))
    return cookies, local_storage, canaries


def _extract_storage_auth(
    local_storage: dict[str, str],
    headers: dict[str, str],
    canaries: list[str],
) -> tuple[str | None, str | None, str | None]:
    """Scan localStorage items for tokens, csrf, tenant_id, and username."""
    csrf_token: str | None = None
    tenant_id: str | None = None
    username: str | None = None

    for k, v in local_storage.items():
        k_lower = k.lower()
        if "token" in k_lower or "jwt" in k_lower or "auth" in k_lower:
            if "authorization" not in (h.lower() for h in headers) and (
                v.startswith("ey") or (len(v) > 20 and not v.startswith("{"))
            ):
                headers["Authorization"] = f"Bearer {v}"
            if v.startswith("ey") and "." in v:
                claims, jwt_can = extract_jwt_claims_and_canaries(v)
                for c in jwt_can:
                    if c not in canaries:
                        canaries.append(c)
                tenant_id = tenant_id or (
                    str(claims["tenant_id"]) if "tenant_id" in claims else None
                )
                tenant_id = tenant_id or (str(claims["org_id"]) if "org_id" in claims else None)
                username = username or (str(claims["email"]) if "email" in claims else None)
                username = username or (str(claims["sub"]) if "sub" in claims else None)
        if ("csrf" in k_lower or "xsrf" in k_lower) and not csrf_token:
            csrf_token = v

    return csrf_token, tenant_id, username


def extract_profile_session(
    profile_dir_or_name: Path | str,
) -> dict[str, Any]:
    """Extract cookies, auth_headers, localStorage, canaries, and origin for a principal.

    Checks:
    1. Consolidated session file /workspace/.metis/sessions.json (keyed by principal name).
    2. Principal-specific JSON files (/workspace/.metis/profiles/<name>/session.json, etc.).
    3. state.json exported by Playwright storage state.
    4. Chromium SQLite Cookies database (Default/Network/Cookies, Default/Cookies, etc.).
    """
    p_str = str(profile_dir_or_name).strip()
    p_name = Path(p_str).name.lower()
    if p_name.endswith(".json"):
        p_name = p_name[:-5]

    cookies: dict[str, str] = {}
    auth_headers: dict[str, str] = {}
    local_storage: dict[str, str] = {}
    canaries: list[str] = []
    origin: str | None = None

    # 1. Consolidated session file: /workspace/.metis/sessions.json
    consolidated_path = Path("/workspace/.metis/sessions.json")
    if consolidated_path.exists():
        try:
            cons_data = json.loads(consolidated_path.read_text(encoding="utf-8"))
            if isinstance(cons_data, dict):
                origin = cons_data.get("origin")
                if p_name in cons_data and isinstance(cons_data[p_name], dict):
                    user_block = cons_data[p_name]
                    cookies.update(user_block.get("cookies") or {})
                    auth_headers.update(
                        user_block.get("auth_headers") or user_block.get("headers") or {}
                    )
                    local_storage.update(
                        user_block.get("local_storage") or user_block.get("storage") or {}
                    )
                    if user_block.get("canaries"):
                        canaries.extend(user_block["canaries"])
                    if user_block.get("origin"):
                        origin = user_block["origin"]
        except Exception as exc:  # noqa: BLE001
            logger.debug("Failed reading consolidated sessions %s: %s", consolidated_path, exc)

    # 2. Principal-specific JSON files
    path = Path(profile_dir_or_name)
    candidates = [
        path / "session.json",
        path / "auth.json",
        path.with_suffix(".json"),
        Path("/workspace/.metis/profiles") / f"{p_name}.json",
        Path("/workspace/.metis/profiles") / p_name / "session.json",
    ]
    for candidate in candidates:
        if candidate.exists() and candidate.is_file():
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    target_block = data.get(p_name, data) if p_name in data else data
                    if isinstance(target_block, dict):
                        if target_block.get("cookies"):
                            raw_c = target_block["cookies"]
                            if isinstance(raw_c, list):
                                cookies.update(_parse_cookies_list(raw_c))
                            elif isinstance(raw_c, dict):
                                cookies.update(raw_c)
                        if target_block.get("auth_headers") or target_block.get("headers"):
                            auth_headers.update(
                                target_block.get("auth_headers") or target_block.get("headers") or {}
                            )
                        if target_block.get("local_storage") or target_block.get("storage"):
                            local_storage.update(
                                target_block.get("local_storage") or target_block.get("storage") or {}
                            )
                        if target_block.get("canaries"):
                            for can in target_block["canaries"]:
                                if can not in canaries:
                                    canaries.append(can)
                        if target_block.get("origin") and not origin:
                            origin = target_block["origin"]
            except Exception as exc:  # noqa: BLE001
                logger.debug("Failed reading candidate JSON %s: %s", candidate, exc)

    # 3. Check for state.json (Playwright storage state format)
    state_candidates = [
        path / "state.json",
        Path("/workspace/.metis/profiles") / p_name / "state.json",
    ]
    for state_file in state_candidates:
        if state_file.exists():
            try:
                st_cookies, st_storage, st_canaries = parse_browser_storage_state(
                    state_file.read_text(encoding="utf-8")
                )
                cookies.update(st_cookies)
                local_storage.update(st_storage)
                for c in st_canaries:
                    if c not in canaries:
                        canaries.append(c)
                break
            except Exception as exc:  # noqa: BLE001
                logger.debug("Failed reading state.json in %s: %s", state_file, exc)

    # 4. Check for Chromium SQLite Cookies database
    cookie_candidates = [
        path / "Default" / "Network" / "Cookies",
        path / "Default" / "Cookies",
        path / "Network" / "Cookies",
        path / "Cookies",
    ]
    cookie_db = next((c for c in cookie_candidates if c.exists()), None)
    if cookie_db:
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(delete=False) as tmp_file:
                tmp_path = Path(tmp_file.name)
            shutil.copy2(cookie_db, tmp_path)
            conn = sqlite3.connect(tmp_path)
            cursor = conn.cursor()
            cursor.execute("SELECT name, value FROM cookies")
            for name, value in cursor.fetchall():
                if name and value:
                    str_name = str(name).strip()
                    str_val = str(value).strip()
                    if str_name and str_val:
                        cookies[str_name] = str_val
                        if str_val.startswith("ey") and "." in str_val:
                            _, jwt_can = extract_jwt_claims_and_canaries(str_val)
                            for c in jwt_can:
                                if c not in canaries:
                                    canaries.append(c)
            conn.close()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Failed extracting cookies from SQLite %s: %s", cookie_db, exc)
        finally:
            if tmp_path and tmp_path.exists():
                with contextlib.suppress(OSError):
                    tmp_path.unlink()

    # Scan local_storage for Authorization headers and canaries
    _extract_storage_auth(local_storage, auth_headers, canaries)

    return {
        "cookies": cookies,
        "auth_headers": auth_headers,
        "local_storage": local_storage,
        "canaries": canaries,
        "origin": origin,
    }


def extract_profile_cookies_and_storage(
    profile_dir: Path | str,
) -> tuple[dict[str, str], dict[str, str], list[str]]:
    """Extract cookies, localStorage, and identifier canaries from a Chromium profile directory."""
    sess = extract_profile_session(profile_dir)
    return sess["cookies"], sess["local_storage"], sess["canaries"]


def harvest_session_from_dict(
    name: str,
    role: str,
    *,
    cookies: dict[str, str] | None = None,
    local_storage: dict[str, str] | None = None,
    captured_headers: dict[str, str] | None = None,
    origin: str | None = None,
    extra_canaries: list[str] | None = None,
    notes: str | None = None,
) -> HarvestedSession:
    """Consolidate browser cookies, web storage, and HTTP headers into a HarvestedSession."""
    resolved_cookies = dict(cookies or {})
    resolved_headers = dict(captured_headers or {})
    canaries: list[str] = list(extra_canaries or [])

    ls_csrf, ls_tenant, ls_user = _extract_storage_auth(
        local_storage or {}, resolved_headers, canaries
    )
    csrf_token = ls_csrf
    tenant_id = ls_tenant
    username = ls_user

    # Inspect cookies for anti-CSRF
    if not csrf_token:
        for c_name, c_val in resolved_cookies.items():
            cn_lower = c_name.lower()
            if "csrf" in cn_lower or "xsrf" in cn_lower:
                csrf_token = c_val
                break

    # Inspect headers for anti-CSRF or tenant
    for h_name, h_val in resolved_headers.items():
        hn_lower = h_name.lower()
        if ("csrf" in hn_lower or "xsrf" in hn_lower) and not csrf_token:
            csrf_token = h_val
        if ("tenant" in hn_lower or "org" in hn_lower) and not tenant_id:
            tenant_id = h_val

    return HarvestedSession(
        name=name,
        role=role,
        cookies=resolved_cookies,
        auth_headers=resolved_headers,
        origin=origin,
        tenant_id=tenant_id,
        csrf_token=csrf_token,
        username=username,
        owned_canaries=canaries,
        notes=notes or f"Harvested via Interactive Tri-Profile Gateway for {name}",
    )


def register_tri_profiles(
    session_a: HarvestedSession,
    session_b: HarvestedSession,
    session_c: HarvestedSession | None = None,
    *,
    origin: str | None = None,
) -> dict[str, Any]:
    """Register User A (Owner), User B (Attacker), User C (ATO Testbed), and Unauthenticated baseline principals.

    Args:
        session_a: Harvested session for Primary User (Owner / High-privilege / Tenant A).
        session_b: Harvested session for Secondary User (Attacker / Lower-privilege / Tenant B).
        session_c: Optional harvested session for User C (Dedicated ATO testbed / Tenant C).
        origin: Optional common target origin URL to bind sessions to.

    Returns:
        Summary dictionary with registered principal details.
    """
    if origin:
        session_a.origin = session_a.origin or origin
        session_b.origin = session_b.origin or origin
        if session_c:
            session_c.origin = session_c.origin or origin

    from metis.tools.principals.tools import add_principal  # noqa: PLC0415

    add_principal(**session_a.to_principal_args())
    add_principal(**session_b.to_principal_args())
    if session_c:
        add_principal(**session_c.to_principal_args())
    add_principal(
        name="unauth",
        role="anonymous",
        origin=origin,
        auth_headers={},
        cookies={},
        notes="Unauthenticated baseline principal for public-endpoint validation",
    )

    c_msg = f", User C ({session_c.name})" if session_c else ""
    logger.info(
        "Successfully registered profiles: User A (%s), User B (%s)%s, Unauth",
        session_a.name,
        session_b.name,
        c_msg,
    )

    has_auth = bool(
        session_a.cookies
        or session_a.auth_headers
        or session_b.cookies
        or session_b.auth_headers
        or (session_c and (session_c.cookies or session_c.auth_headers))
    )
    if origin and has_auth:
        keepalive = SessionKeepAliveManager(target_origin=origin)
        keepalive.start()
        KeepAliveRegistry.set(keepalive)
        logger.info("Session Keep-Alive loop activated for origin: %s", origin)

    principals_info: dict[str, Any] = {
        "user_a": {
            "name": session_a.name,
            "role": session_a.role,
            "cookies_count": len(session_a.cookies),
            "headers_count": len(session_a.auth_headers),
            "canaries": session_a.owned_canaries,
            "tenant_id": session_a.tenant_id,
        },
        "user_b": {
            "name": session_b.name,
            "role": session_b.role,
            "cookies_count": len(session_b.cookies),
            "headers_count": len(session_b.auth_headers),
            "canaries": session_b.owned_canaries,
            "tenant_id": session_b.tenant_id,
        },
        "unauth": {
            "name": "unauth",
            "role": "anonymous",
        },
    }
    if session_c:
        principals_info["user_c"] = {
            "name": session_c.name,
            "role": session_c.role,
            "cookies_count": len(session_c.cookies),
            "headers_count": len(session_c.auth_headers),
            "canaries": session_c.owned_canaries,
            "tenant_id": session_c.tenant_id,
        }

    return {
        "success": True,
        "principals": principals_info,
    }


register_quad_profiles = register_tri_profiles


def generate_vnc_startup_script(
    *,
    target_url: str,
    login_url: str | None = None,
    novnc_port: int = DEFAULT_NOVNC_PORT,
    display: str = ":99",
) -> str:
    """Generate shell startup script for containerized Xvfb + noVNC desktop.

    Spawns Xvfb virtual framebuffer, fluxbox window manager, x11vnc,
    websockify (noVNC), and opens three Chromium windows side-by-side for User A, User B, and User C.
    """
    effective_login = login_url or target_url
    return f"""#!/bin/bash
set +e

DISPLAY_NUM="{display}"
NOVNC_PORT="{novnc_port}"
TARGET_LOGIN="{effective_login}"

# 0. Ensure GUI & VNC packages (xvfb, x11vnc, fluxbox, novnc, websockify) are installed
if ! command -v Xvfb >/dev/null 2>&1 || \
   ! command -v x11vnc >/dev/null 2>&1 || \
   ! command -v websockify >/dev/null 2>&1; then
    echo "Installing missing GUI and VNC packages..."
    VNC_PKGS="xvfb x11vnc fluxbox novnc websockify"
    APT_UNP="env -u http_proxy -u https_proxy -u ALL_PROXY -u HTTP_PROXY -u HTTPS_PROXY"
    APT_OPT="-o Acquire::http::Proxy=false -o Acquire::https::Proxy=false"
    if command -v sudo >/dev/null 2>&1; then
        $APT_UNP sudo apt-get update -qq $APT_OPT && \
        $APT_UNP sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
             $APT_OPT --no-install-recommends $VNC_PKGS >/tmp/vnc_install.log 2>&1 || true
    else
        $APT_UNP apt-get update -qq $APT_OPT && \
        $APT_UNP DEBIAN_FRONTEND=noninteractive apt-get install -y \
             $APT_OPT --no-install-recommends $VNC_PKGS >/tmp/vnc_install.log 2>&1 || true
    fi
fi

# Clean stale X11 sockets, fluxbox locks, and Singleton profile locks from prior runs
DISP_ID="${{DISPLAY_NUM#:}}"
rm -f "/tmp/.X${{DISP_ID}}-lock" "/tmp/.X11-unix/X${{DISP_ID}}" 2>/dev/null || true
rm -f /workspace/.metis/profiles/user_a/Singleton* 2>/dev/null || true
rm -f /workspace/.metis/profiles/user_b/Singleton* 2>/dev/null || true
rm -f /workspace/.metis/profiles/user_c/Singleton* 2>/dev/null || true
rm -f /workspace/.metis/profiles/unauth/Singleton* 2>/dev/null || true

# Kill any stale/frozen Chromium instances holding the profiles
pkill -9 -f "user_a" 2>/dev/null || true
pkill -9 -f "user_b" 2>/dev/null || true
pkill -9 -f "user_c" 2>/dev/null || true

# Ensure profile directories exist with permissive permissions
mkdir -p /workspace/.metis/profiles/user_a \
         /workspace/.metis/profiles/user_b \
         /workspace/.metis/profiles/user_c \
         /workspace/.metis/profiles/unauth
if command -v sudo >/dev/null 2>&1; then
    sudo chown -R "$(id -u):$(id -g)" /workspace/.metis/profiles 2>/dev/null || true
fi
chmod -R 777 /workspace/.metis/profiles 2>/dev/null || true

# Configure environment
export DISPLAY="$DISPLAY_NUM"
export HOME="${{HOME:-/home/pentester}}"
export XAUTHORITY="${{HOME}}/.Xauthority"
touch "$XAUTHORITY" 2>/dev/null || true

# Suppress fluxbox missing wallpaper warning and modal fbsetbg xmessage popups
mkdir -p "$HOME/.fluxbox" 2>/dev/null || true
touch "$HOME/.fluxbox/lastwallpaper" 2>/dev/null || true
if [ ! -f "$HOME/.fluxbox/init" ] || ! grep -q "rootCommand" "$HOME/.fluxbox/init" 2>/dev/null; then
    echo "session.screen0.rootCommand: false" >> "$HOME/.fluxbox/init" 2>/dev/null || true
fi
pkill -9 xmessage 2>/dev/null || true

# 1. Start Xvfb virtual framebuffer if not already running
if ! pgrep -f "Xvfb $DISPLAY_NUM" > /dev/null 2>&1; then
    echo "Starting Xvfb on display $DISPLAY_NUM..."
    nohup Xvfb "$DISPLAY_NUM" -screen 0 1920x1080x24 > /tmp/xvfb.log 2>&1 &
    sleep 1
fi

# 2. Start window manager and set visible backdrop
if command -v fluxbox > /dev/null 2>&1; then
    if ! pgrep -x "fluxbox" > /dev/null 2>&1; then
        echo "Starting fluxbox..."
        nohup fluxbox > /tmp/fluxbox.log 2>&1 &
        sleep 1
    fi
    (command -v xsetroot >/dev/null 2>&1 && xsetroot -solid "#1e1e2e") || true
fi

# 3. Start x11vnc server
if ! pgrep -x "x11vnc" > /dev/null 2>&1; then
    echo "Starting x11vnc on port 5900..."
    nohup x11vnc -display "$DISPLAY_NUM" -forever -shared \
                 -rfbport 5900 -nopw > /tmp/x11vnc.log 2>&1 &
    sleep 1
fi

# 4. Start websockify / noVNC web server
if ! pgrep -f "websockify.*$NOVNC_PORT" > /dev/null 2>&1; then
    echo "Starting noVNC websockify bridge on port $NOVNC_PORT..."
    NOVNC_DIR="/usr/share/novnc"
    if [ ! -d "$NOVNC_DIR" ]; then
        NOVNC_DIR="/opt/novnc"
    fi
    if [ -f "$NOVNC_DIR/vnc.html" ] && [ ! -f "$NOVNC_DIR/index.html" ]; then
        ln -sf "$NOVNC_DIR/vnc.html" "$NOVNC_DIR/index.html" 2>/dev/null || true
    fi
    nohup websockify --web "$NOVNC_DIR" 0.0.0.0:"$NOVNC_PORT" \
                     127.0.0.1:5900 > /tmp/websockify.log 2>&1 &
    sleep 1
fi

# 5. Locate Chromium binary
CHROMIUM_BIN=$(command -v chromium || command -v chromium-browser || command -v google-chrome || echo "")
if [ -z "$CHROMIUM_BIN" ] && [ -x "/usr/bin/chromium" ]; then
    CHROMIUM_BIN="/usr/bin/chromium"
fi

# Robust container X11 Chromium flags preventing D-Bus, Ozone, and sandbox crashes.
# WebGL & SwiftShader software rendering are enabled so client-side bot challenges (Kasada, Turnstile,
# DataDome, Akamai) can execute canvas/WebGL fingerprinting without crashing into a blank page.
# Note: setuid sandbox disable switch is intentionally omitted as modern Chromium warns on it with an infobar.
CHROMIUM_FLAGS=(
    --no-first-run
    --no-default-browser-check
    --no-sandbox
    --disable-infobars
    --disable-dev-shm-usage
    --ignore-gpu-blocklist
    --enable-webgl
    --use-gl=angle
    --use-angle=swiftshader
    --enable-unsafe-swiftshader
    --ozone-platform=x11
    --password-store=basic
    --use-mock-keychain
    --disable-blink-features=AutomationControlled
    --disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider
    --disable-default-apps
    --disable-extensions
    --disable-sync
    --window-size=630,1020
)

# Dual-path proxy & anti-bot challenge bypass handling:
# Challenge endpoints (Kasada, Cloudflare Turnstile, DataDome, PerimeterX, Akamai) must NOT
# be intercepted by local TLS MITM proxies (like Caido on 48080) because non-browser TLS
# handshakes (e.g. Rustls JA3/JA4) trigger immediate verification failure and challenge loops.
# When proxy interception is not explicitly enabled in /workspace/.metis/proxy.json, Chromium
# MUST use --no-proxy-server to prevent inheriting container-wide proxy environment variables (Caido)
# that result in broken TLS handshakes or unhandled database connection errors.
CHALLENGE_BYPASS_LIST="<-loopback>,challenges.cloudflare.com,*.kasada.io,client.datadome.co,*.perimeterx.net,*.humansecurity.com,*.akamaized.net,geo.captcha-delivery.com,*.arkoselabs.com,*.recaptcha.net,*.hcaptcha.com"

if [ -f "/workspace/.metis/proxy.json" ]; then
    EFF_PROXY=$(grep -o '"effective_proxy_url": "[^"]*"' /workspace/.metis/proxy.json 2>/dev/null | cut -d'"' -f4)
    PROXY_ENABLED=$(grep -o '"enabled": [^,}}]*' /workspace/.metis/proxy.json 2>/dev/null | cut -d':' -f2 | tr -d ' ')
    if [ "$PROXY_ENABLED" = "true" ] && [ -n "$EFF_PROXY" ]; then
        CHROMIUM_FLAGS+=(
            "--proxy-server=$EFF_PROXY"
            "--proxy-bypass-list=$CHALLENGE_BYPASS_LIST"
            "--ignore-certificate-errors"
        )
    else
        CHROMIUM_FLAGS+=(
            "--no-proxy-server"
        )
    fi
else
    CHROMIUM_FLAGS+=(
        "--no-proxy-server"
    )
fi

TARGET_URL="${{TARGET_LOGIN}}"
if [ -z "$TARGET_URL" ]; then
    TARGET_URL="about:blank"
fi

# 6. Launch Chromium for User A (Left Window)
echo "Launching Chromium User A (Left Window)..."
nohup "$CHROMIUM_BIN" \
    --user-data-dir=/workspace/.metis/profiles/user_a \
    --window-position=5,5 \
    "${{CHROMIUM_FLAGS[@]}}" \
    "$TARGET_URL" > /tmp/chromium_user_a.log 2>&1 &

sleep 1

# 7. Launch Chromium for User B (Center Window)
echo "Launching Chromium User B (Center Window)..."
nohup "$CHROMIUM_BIN" \
    --user-data-dir=/workspace/.metis/profiles/user_b \
    --window-position=645,5 \
    "${{CHROMIUM_FLAGS[@]}}" \
    "$TARGET_URL" > /tmp/chromium_user_b.log 2>&1 &

sleep 1

# 8. Launch Chromium for User C (Right Window)
echo "Launching Chromium User C (Right Window)..."
nohup "$CHROMIUM_BIN" \
    --user-data-dir=/workspace/.metis/profiles/user_c \
    --window-position=1285,5 \
    "${{CHROMIUM_FLAGS[@]}}" \
    "$TARGET_URL" > /tmp/chromium_user_c.log 2>&1 &

# 9. Verify Chromium launched and stayed active
sleep 2
USER_A_OK=false
USER_B_OK=false
USER_C_OK=false

for i in $(seq 1 6); do
    if pgrep -f "[u]ser-data-dir=/workspace/.metis/profiles/user_a" >/dev/null 2>&1; then
        USER_A_OK=true
        break
    fi
    sleep 0.5
done

for i in $(seq 1 6); do
    if pgrep -f "[u]ser-data-dir=/workspace/.metis/profiles/user_b" >/dev/null 2>&1; then
        USER_B_OK=true
        break
    fi
    sleep 0.5
done

for i in $(seq 1 6); do
    if pgrep -f "[u]ser-data-dir=/workspace/.metis/profiles/user_c" >/dev/null 2>&1; then
        USER_C_OK=true
        break
    fi
    sleep 0.5
done

if [ "$USER_A_OK" = true ]; then
    echo "✅ Chromium User A (Left Window) is running"
else
    echo "⚠️ Chromium User A failed to start. Last log lines:"
    tail -n 25 /tmp/chromium_user_a.log 2>/dev/null || true
fi

if [ "$USER_B_OK" = true ]; then
    echo "✅ Chromium User B (Center Window) is running"
else
    echo "⚠️ Chromium User B failed to start. Last log lines:"
    tail -n 25 /tmp/chromium_user_b.log 2>/dev/null || true
fi

if [ "$USER_C_OK" = true ]; then
    echo "✅ Chromium User C (Right Window) is running"
else
    echo "⚠️ Chromium User C failed to start. Last log lines:"
    tail -n 25 /tmp/chromium_user_c.log 2>/dev/null || true
fi

# 10. Wait for websockify / noVNC to be actively listening
for i in $(seq 1 30); do
    if (command -v nc >/dev/null 2>&1 && nc -z 127.0.0.1 "$NOVNC_PORT") || \
       (command -v curl >/dev/null 2>&1 && \
        curl -s -f -o /dev/null "http://127.0.0.1:$NOVNC_PORT/vnc.html"); then
        echo "✅ noVNC websockify bridge is listening on port $NOVNC_PORT"
        break
    fi
    sleep 0.5
done

echo "✅ Interactive Tri-Profile Browser Gateway running on port $NOVNC_PORT"
"""  # noqa: S608


class SessionKeepAliveManager:
    """Manages background keepalive pings to keep authenticated sessions active."""

    def __init__(
        self,
        target_origin: str,
        interval_seconds: int = DEFAULT_KEEPALIVE_INTERVAL,
    ) -> None:
        self.target_origin = target_origin
        self.interval = interval_seconds
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()

    async def _ping_principal(self, principal_name: str) -> None:
        """Send a lightweight ping request for the principal to keep its session warm."""
        from metis.tools.principals.tools import get_principal_record  # noqa: PLC0415

        record = get_principal_record(principal_name)
        if not record:
            return

        headers = dict(record.get("auth_headers") or {})
        cookies = dict(record.get("cookies") or {})
        if not headers and not cookies:
            return

        if cookies and "Cookie" not in headers:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())

        try:
            # Using verify=False because local sandbox routes through testing MITM CA
            async with httpx.AsyncClient(verify=False, timeout=10.0) as client:  # noqa: S501
                resp = await client.get(self.target_origin, headers=headers)
                logger.debug(
                    "Keep-alive ping for %s returned status %d",
                    principal_name,
                    resp.status_code,
                )
        except (httpx.HTTPError, OSError) as exc:
            logger.debug("Keep-alive ping failed for %s: %s", principal_name, exc)

    async def _loop(self) -> None:
        logger.info("Session Keep-Alive loop started for target: %s", self.target_origin)
        while not self._stop_event.is_set():
            try:
                await asyncio.sleep(self.interval)
                if self._stop_event.is_set():
                    break
                await self._ping_principal("user_a")
                await self._ping_principal("user_b")
                await self._ping_principal("user_c")
            except asyncio.CancelledError:
                break
            except (RuntimeError, ValueError) as exc:
                logger.debug("Keep-alive iteration error: %s", exc)

    def start(self) -> None:
        """Start the background keep-alive loop if an event loop is running."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            logger.debug("No running event loop; keep-alive loop deferred")
            return

        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = loop.create_task(self._loop())

    def stop(self) -> None:
        """Stop the background keep-alive loop."""
        self._stop_event.set()
        if self._task and not self._task.done():
            self._task.cancel()
        self._task = None

    @property
    def is_running(self) -> bool:
        """Return whether keepalive loop is actively running."""
        return self._task is not None and not self._task.done()


class KeepAliveRegistry:
    """Singleton container to manage the active session keep-alive instance."""

    _instance: SessionKeepAliveManager | None = None

    @classmethod
    def get(cls) -> SessionKeepAliveManager | None:
        return cls._instance

    @classmethod
    def set(cls, mgr: SessionKeepAliveManager | None) -> None:
        if cls._instance and cls._instance.is_running:
            cls._instance.stop()
        cls._instance = mgr


async def launch_interactive_vnc_gateway(
    sandbox_session: Any,
    *,
    target_url: str,
    login_url: str | None = None,
    novnc_port: int = DEFAULT_NOVNC_PORT,
) -> str:
    """Stage and execute the VNC startup script in the sandbox session, and resolve the web URL.

    Args:
        sandbox_session: The active sandbox session (with .exec and .resolve_exposed_port).
        target_url: The target base URL.
        login_url: Optional explicit login URL.
        novnc_port: Internal noVNC port (default 6080).

    Returns:
        The host-accessible web URL (e.g. http://127.0.0.1:32768/vnc.html).
    """
    from metis.runtime.session_manager import resolve_novnc_url  # noqa: PLC0415

    script_content = generate_vnc_startup_script(
        target_url=target_url,
        login_url=login_url,
        novnc_port=novnc_port,
    ).replace("\r\n", "\n")

    b64_script = base64.b64encode(script_content.encode("utf-8")).decode("ascii")
    exec_cmd = (
        f"echo '{b64_script}' | base64 -d > /tmp/start_novnc.sh && "
        "sed -i 's/\\r$//' /tmp/start_novnc.sh 2>/dev/null || true; "
        "chmod +x /tmp/start_novnc.sh && "
        "bash /tmp/start_novnc.sh"
    )

    try:
        res = await sandbox_session.exec("bash", "-c", exec_cmd, timeout=180)
        stdout = (
            res.stdout.decode("utf-8", errors="replace")
            if hasattr(res, "stdout") and isinstance(res.stdout, bytes)
            else str(getattr(res, "stdout", "") or "")
        )
        stderr = (
            res.stderr.decode("utf-8", errors="replace")
            if hasattr(res, "stderr") and isinstance(res.stderr, bytes)
            else str(getattr(res, "stderr", "") or "")
        )
        if stdout:
            logger.info("VNC startup script output:\n%s", stdout)
        if not res.ok():
            logger.warning("VNC startup script returned non-zero (%s): %s", res.exit_code, stderr)
    except (RuntimeError, OSError) as exc:
        logger.warning("Failed executing VNC startup script in sandbox: %s", exc)

    vnc_url = await resolve_novnc_url(sandbox_session)

    # Verify gateway availability from the host before returning to the caller.
    try:
        base_probe_url = vnc_url.split("?")[0]
        async with httpx.AsyncClient(timeout=1.0) as client:
            for _ in range(5):
                try:
                    resp = await client.get(base_probe_url)
                    if resp.status_code == 200:
                        logger.info("VNC gateway verified reachable at %s", vnc_url)
                        break
                except (httpx.HTTPError, OSError):
                    await asyncio.sleep(0.5)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Host-side VNC readiness probe note: %s", exc)

    return vnc_url
