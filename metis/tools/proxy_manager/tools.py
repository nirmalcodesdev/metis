"""Host-side @function_tool for dynamic egress proxy management and IP switching."""

from __future__ import annotations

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
    del ctx  # Unused by manager logic
    manager = get_proxy_manager()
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
