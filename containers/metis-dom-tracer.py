#!/app/.venv/bin/python
"""Pre-navigation CDP DOM, CSPT & postMessage runtime tracer for Metis sandbox."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from playwright.async_api import async_playwright


try:
    from browser_tracer import (
        PRE_NAV_INIT_SCRIPT,
        analyze_csp_header,
        build_postmessage_probe_payloads,
    )
except ImportError:  # pragma: no cover - fallback when executed from repo root
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from metis.tools.browser_tracer import (
        PRE_NAV_INIT_SCRIPT,
        analyze_csp_header,
        build_postmessage_probe_payloads,
    )

logger = logging.getLogger(__name__)


async def _collect_cdp_message_listeners(cdp: Any) -> list[dict[str, Any]]:
    """Query CDP DOMDebugger.getEventListeners on window for attached message listeners."""
    listeners: list[dict[str, Any]] = []
    try:
        win_obj = await cdp.send(
            "Runtime.evaluate", {"expression": "window", "returnByValue": False}
        )
        obj_id = win_obj.get("result", {}).get("objectId")
        if obj_id:
            resp = await cdp.send("DOMDebugger.getEventListeners", {"objectId": obj_id})
            listeners.extend(
                {
                    "type": listener.get("type"),
                    "scriptId": listener.get("scriptId"),
                    "lineNumber": listener.get("lineNumber"),
                    "columnNumber": listener.get("columnNumber"),
                    "handler_preview": (listener.get("handler") or {}).get(
                        "description", ""
                    )[:1000],
                }
                for listener in resp.get("listeners", [])
                if listener.get("type") == "message"
            )
    except Exception:  # noqa: BLE001
        logger.debug("CDP getEventListeners failed", exc_info=True)
    return listeners


async def _run_pm_probes(page: Any, canary: str) -> list[str]:
    """Probe message listeners via ES6 Proxy to uncover expected event.data shape."""
    discovered_paths: list[str] = []
    try:
        initial_paths = await page.evaluate(
            """(canaryVal) => {
                const probe = {
                    type: canaryVal, action: canaryVal, event: canaryVal,
                    command: canaryVal, method: canaryVal, id: canaryVal,
                    url: 'https://example.invalid/' + canaryVal,
                    html: canaryVal, data: canaryVal,
                    payload: { html: canaryVal, url: canaryVal }
                };
                return window.__metis_dispatch_traced_postmessage
                    ? window.__metis_dispatch_traced_postmessage(
                        probe, 'https://attacker.example'
                    )
                    : [];
            }""",
            canary,
        )
        if isinstance(initial_paths, list):
            discovered_paths.extend(initial_paths)

        smart_payloads = build_postmessage_probe_payloads(
            discovered_paths, canary=canary
        )
        for pm_payload in smart_payloads:
            await page.evaluate(
                """(payload) => {
                    if (window.__metis_dispatch_traced_postmessage) {
                        window.__metis_dispatch_traced_postmessage(
                            payload, 'https://attacker.example'
                        );
                    }
                }""",
                pm_payload,
            )
        await page.wait_for_timeout(400)
    except Exception:  # noqa: BLE001
        logger.debug("Proxy postMessage probe failed", exc_info=True)
    return sorted(set(discovered_paths))


async def trace_url(
    url: str,
    *,
    canary: str = "metis7x",
    probe_postmessage: bool = True,
    headers: dict[str, str] | None = None,
    timeout_ms: int = 15000,
) -> dict[str, Any]:
    """Open URL with pre-navigation DOM/CSPT/postMessage tracing and CDP inspection."""
    proxy_url = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
    launch_kwargs: dict[str, Any] = {
        "headless": True,
        "executable_path": os.environ.get("AGENT_BROWSER_EXECUTABLE_PATH", "/usr/bin/chromium"),
        "args": [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-blink-features=AutomationControlled",
        ],
    }
    if proxy_url:
        launch_kwargs["proxy"] = {"server": proxy_url}

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(**launch_kwargs)
        context_kwargs: dict[str, Any] = {"ignore_https_errors": True}
        if headers:
            context_kwargs["extra_http_headers"] = headers

        context = await browser.new_context(**context_kwargs)
        await context.add_init_script(f"window.__METIS_CANARY = {json.dumps(canary)};")
        await context.add_init_script(PRE_NAV_INIT_SCRIPT)

        page = await context.new_page()
        cdp = await context.new_cdp_session(page)

        csp_header = ""
        response_status = 0
        nav_error = ""
        try:
            resp = await page.goto(url, wait_until="networkidle", timeout=timeout_ms)
            if resp:
                response_status = resp.status
                csp_header = resp.headers.get("content-security-policy", "")
        except Exception as nav_exc:  # noqa: BLE001
            nav_error = str(nav_exc)

        await page.wait_for_timeout(800)

        cdp_message_listeners = await _collect_cdp_message_listeners(cdp)
        proxy_paths = await _run_pm_probes(page, canary) if probe_postmessage else []
        trace_data = await page.evaluate("() => window.__metis_dom_trace || {}")
        pm_xss_flag = await page.evaluate("() => window.__metis_pm_xss || null")
        await browser.close()

    return {
        "url": url,
        "status": response_status,
        "nav_error": nav_error,
        "csp_analysis": analyze_csp_header(csp_header),
        "cdp_window_message_listeners": cdp_message_listeners,
        "postmessage_proxy_paths": proxy_paths,
        "postmessage_xss_triggered": pm_xss_flag,
        "trace": trace_data,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Metis Pre-Navigation CDP DOM & postMessage Tracer"
    )
    parser.add_argument("url", help="Target URL to inspect")
    parser.add_argument("--canary", default="metis7x", help="Taint tracking canary token")
    parser.add_argument(
        "--no-pm-probe",
        action="store_true",
        help="Disable Proxy postMessage probing",
    )
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        help="Extra HTTP header in 'Name: Value' format (repeatable)",
    )
    parser.add_argument("--timeout", type=int, default=15000, help="Navigation timeout in ms")
    args = parser.parse_args()

    parsed_headers: dict[str, str] = {}
    for hdr in args.header:
        if ":" in hdr:
            k, v = hdr.split(":", 1)
            parsed_headers[k.strip()] = v.strip()

    result = asyncio.run(
        trace_url(
            args.url,
            canary=args.canary,
            probe_postmessage=not args.no_pm_probe,
            headers=parsed_headers or None,
            timeout_ms=args.timeout,
        )
    )
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
