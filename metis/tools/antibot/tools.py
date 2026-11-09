"""Agent tools for detecting and solving bot barriers and harvesting clearance tokens."""

from __future__ import annotations

import json
import logging
from typing import Any

from agents import RunContextWrapper, function_tool

from metis.tools.antibot.harvester import (
    harvest_clearance_fallback,
    harvest_clearance_in_sandbox,
)
from metis.tools.antibot.storage import (
    _clean_domain,
    get_clearance,
    get_cli_flags,
    get_cookie_header,
    save_clearance,
)
from metis.tools.principals.tools import add_principal
from metis.tools.proxy.caido_api import register_origin_clearance_cookies


logger = logging.getLogger(__name__)


@function_tool(timeout=120, strict_mode=False)
async def harvest_antibot_clearance(
    ctx: RunContextWrapper,
    target_url: str,
    force_refresh: bool = False,
    wait_seconds: int = 15,
    session_name: str = "antibot_harvest",
) -> str:
    """Harvest anti-bot clearance tokens (Kasada, Turnstile, DataDome, Akamai) via stealth browser.

    When recon crawlers (Katana), CLI tools, or subagents encounter anti-bot protection
    (Kasada KP_UIDz, Cloudflare Turnstile cf_clearance, DataDome, Akamai _abck, or AWS WAF),
    call this tool to launch an automated stealth browser session that solves Proof-of-Work
    and canvas challenges and captures valid clearance cookies.

    Captured cookies are automatically persisted to `/workspace/.metis/clearance.json`,
    registered in PrincipalVault, and injected into the Caido proxy session.

    Args:
        target_url: Target URL requiring clearance (e.g. 'https://target.com/api' or 'https://target.com/login').
        force_refresh: Whether to force a fresh browser solve even if valid tokens exist in storage.
        wait_seconds: Maximum seconds to wait for challenge scripts to settle (default 15s).
        session_name: Dedicated browser session identifier (default 'antibot_harvest').

    Returns:
        JSON string containing harvested cookies, headers, CLI flags, and crawler guidance.
    """
    clean_url = target_url.strip()
    if not clean_url:
        return json.dumps({"success": False, "error": "target_url is required"})

    domain = _clean_domain(clean_url)

    # 1. Check existing storage cache if not forcing refresh
    if not force_refresh:
        existing = get_clearance(domain)
        if existing and existing.get("cookies"):
            cli_flags = get_cli_flags(domain)
            cookie_hdr = get_cookie_header(domain) or ""
            return json.dumps(
                {
                    "success": True,
                    "cached": True,
                    "domain": domain,
                    "provider": existing.get("provider", "generic"),
                    "cookies_count": len(existing.get("cookies", {})),
                    "cookies": existing.get("cookies", {}),
                    "user_agent": existing.get("user_agent", ""),
                    "cookie_header": cookie_hdr,
                    "cli_flags": cli_flags,
                    "guidance": (
                        f"Active clearance tokens cached for {domain}. "
                        f"Pass the flags to Katana: `katana -u {clean_url} {' '.join(cli_flags)}`"
                    ),
                },
                indent=2,
            )

    ctx_dict = ctx.context if isinstance(ctx.context, dict) else {}
    sandbox_session = ctx_dict.get("sandbox_session")

    harvest_result: dict[str, Any] = {}

    # 2. Run stealth browser in container sandbox if available
    if sandbox_session is not None and hasattr(sandbox_session, "exec"):
        harvest_result = await harvest_clearance_in_sandbox(
            sandbox_session=sandbox_session,
            target_url=clean_url,
            max_wait=wait_seconds,
            session_name=session_name,
        )

    # 3. Fallback probe if sandbox execution produced no cookies
    if not harvest_result.get("cookies"):
        fallback_res = await harvest_clearance_fallback(clean_url)
        if fallback_res.get("cookies"):
            harvest_result = fallback_res

    cookies = harvest_result.get("cookies", {})
    provider = harvest_result.get("provider", "generic")
    ua = harvest_result.get("user_agent", "")

    if cookies:
        # Register in storage
        save_clearance(domain=domain, cookies=cookies, user_agent=ua, provider=provider)

        # Register in PrincipalVault
        principal_name = f"clearance_{domain.replace('.', '_')}"
        add_principal(
            name=principal_name,
            role="unauth",
            origin=clean_url,
            cookies=cookies,
            notes=f"Harvested anti-bot clearance for {domain} (provider: {provider})",
        )

        # Register in Caido proxy origin registry
        register_origin_clearance_cookies(domain, cookies)

    cli_flags = get_cli_flags(domain)
    cookie_hdr = get_cookie_header(domain) or ""

    return json.dumps(
        {
            "success": bool(cookies),
            "cached": False,
            "domain": domain,
            "provider": provider,
            "cookies_count": len(cookies),
            "cookies": cookies,
            "user_agent": ua,
            "cookie_header": cookie_hdr,
            "cli_flags": cli_flags,
            "guidance": (
                f"Harvested {len(cookies)} tokens for {domain} (provider: {provider}). "
                f"Cleared tokens saved to /workspace/.metis/clearance.json and registered in PrincipalVault. "
                f"For CLI crawlers like Katana, pass: `katana -u {clean_url} {' '.join(cli_flags)}`"
            ),
        },
        indent=2,
    )


@function_tool(timeout=20, strict_mode=False)
async def get_antibot_clearance_status(
    ctx: RunContextWrapper,
    domain: str,
) -> str:
    """Check whether active anti-bot clearance tokens are stored for a domain.

    Args:
        domain: Domain or URL to check (e.g. 'example.com' or 'https://api.example.com').

    Returns:
        JSON string indicating clearance status, expiration time, and CLI arguments.
    """
    clean_dom = _clean_domain(domain)
    rec = get_clearance(clean_dom)
    if not rec:
        return json.dumps(
            {
                "cleared": False,
                "domain": clean_dom,
                "message": f"No active clearance tokens stored for {clean_dom}. Call `harvest_antibot_clearance` first.",
            },
            indent=2,
        )

    cli_flags = get_cli_flags(clean_dom)
    return json.dumps(
        {
            "cleared": True,
            "domain": clean_dom,
            "provider": rec.get("provider", "generic"),
            "expires_at": rec.get("expires_at"),
            "cookies_count": len(rec.get("cookies", {})),
            "cookies": rec.get("cookies", {}),
            "cli_flags": cli_flags,
            "cookie_header": get_cookie_header(clean_dom) or "",
        },
        indent=2,
    )
