"""Host-side @function_tool for dynamic egress proxy management and IP switching."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Literal

from agents import RunContextWrapper, function_tool

from metis.tools.proxy_manager.engine import get_proxy_manager


logger = logging.getLogger(__name__)


@function_tool(timeout=30, strict_mode=False)
async def manage_proxy(
    ctx: RunContextWrapper,
    action: Literal["rotate", "enable", "disable", "status", "test"] = "rotate",
    session_id: str = "",
) -> str:
    """Manage egress proxy routing, rotate IP addresses on demand, or test connectivity.

    Use this tool whenever you encounter:
    - HTTP 429 Too Many Requests or rate limiting.
    - Cloudflare / WAF IP challenge loops.
    - Google reCAPTCHA IP blocks (`ip_blocked: true`, "automated queries detected").
    - Need to test or verify the current egress public IP address.

    Args:
        ctx: SDK run context.
        action: The proxy action to perform:
            - 'rotate': Renew the proxy session to immediately obtain a new egress IP address.
            - 'enable': Turn on proxy routing for requests and solvers.
            - 'disable': Turn off proxy routing (switch to direct connection).
            - 'status': Check current proxy status, active provider, and cached IP.
            - 'test': Test proxy connectivity and fetch current public IP.
        session_id: Optional custom session nonce string to pin a specific rotating session.

    Returns:
        JSON string containing the outcome, new IP address, session details, and status.
    """
    manager = get_proxy_manager()
    inner = ctx.context if hasattr(ctx, "context") and isinstance(ctx.context, dict) else {}
    caido = inner.get("caido_client")
    if getattr(caido, "base_url", None) and isinstance(caido.base_url, str):
        manager.caido_base_url = caido.base_url
    elif hasattr(caido, "peek"):
        shared = caido.peek()
        if (
            shared is not None
            and getattr(shared, "base_url", None)
            and isinstance(shared.base_url, str)
        ):
            manager.caido_base_url = shared.base_url
    elif hasattr(caido, "get"):
        try:
            shared = await asyncio.wait_for(caido.get(), timeout=2.0)
            if getattr(shared, "base_url", None) and isinstance(shared.base_url, str):
                manager.caido_base_url = shared.base_url
        except Exception:  # noqa: BLE001, S110
            pass

    if not manager.caido_base_url:
        sess = inner.get("sandbox_session") or inner.get("session")
        if sess is not None and hasattr(sess, "get_endpoint"):
            try:
                ep = await sess.get_endpoint(48080)
                if ep and ep.port:
                    scheme = getattr(ep, "scheme", "http") or "http"
                    host = getattr(ep, "host", "127.0.0.1") or "127.0.0.1"
                    manager.caido_base_url = f"{scheme}://{host}:{ep.port}"
            except Exception:  # noqa: BLE001, S110
                pass

    norm_action = action.strip().lower()

    if session_id:
        with manager._lock:
            manager.current_session_nonce = session_id.strip()

    if norm_action == "rotate":
        result = manager.rotate(session_nonce=session_id.strip() if session_id else None)
    elif norm_action == "enable":
        result = manager.enable()
    elif norm_action == "disable":
        result = manager.disable()
    elif norm_action == "status":
        result = manager.get_status()
    elif norm_action == "test":
        result = manager.test_connection()
    else:
        return json.dumps({
            "success": False,
            "error": f"Unknown action: {action}. Must be one of rotate, enable, disable, status, test",
        })

    return json.dumps(result, indent=2)
