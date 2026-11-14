"""``query_surface`` — read the scan's attack-surface model.

The model (``metis.recon.surface``) is populated deterministically by bootstrap
probes, parsed API specs, and any agent recording; this tool is how agents —
root, coordinators, and leaf workers — consult it and, most importantly, ask
for the reconciliation gaps: declared endpoints never exercised, so no
discovered surface silently escapes testing.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from agents import RunContextWrapper, function_tool

from metis.recon.surface import (
    compute_surface_gaps,
    get_global_surface,
    surface_is_bound,
)


logger = logging.getLogger(__name__)

_LIST_CAP = 400


@function_tool(timeout=30)
async def query_surface(ctx: RunContextWrapper, section: str = "summary") -> str:
    """Inspect the scan's attack-surface model — the structured inventory of
    everything recon, probes, and API specs have discovered.

    Use it before deciding what to test next, and at wrap-up to confirm nothing
    discovered was left untouched.

    Args:
        section: One of ``summary`` (counts + signals), ``routes`` (observed
            requests and their sources), ``spec_endpoints`` (operations parsed
            from OpenAPI/Swagger contracts), ``gaps`` (declared spec endpoints
            never seen in proxy traffic — the reconciliation deltas), or
            ``probes`` (bootstrap probe outcomes).
    """
    if not surface_is_bound():
        return json.dumps(
            {"success": False, "error": "attack-surface model is not bound to this run"},
            ensure_ascii=False,
        )
    section = (section or "summary").strip().lower()
    model = get_global_surface()
    snapshot = model.snapshot()

    if section == "routes":
        routes = list(snapshot["routes"].values())
        return _dump({"count": len(routes), "routes": routes[:_LIST_CAP]})
    if section == "spec_endpoints":
        endpoints = list(snapshot["spec_endpoints"].values())
        return _dump({"count": len(endpoints), "spec_endpoints": endpoints[:_LIST_CAP]})
    if section == "probes":
        return _dump({"count": len(snapshot["probes"]), "probes": snapshot["probes"][:_LIST_CAP]})
    if section == "gaps":
        return _dump(await _gaps_payload(ctx, snapshot))

    return _dump(
        {
            "success": True,
            "routes": len(snapshot["routes"]),
            "spec_endpoints": len(snapshot["spec_endpoints"]),
            "probes": len(snapshot["probes"]),
            "signals": snapshot["signals"][:10],
        }
    )


def _dump(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, default=str)


async def _gaps_payload(ctx: RunContextWrapper, snapshot: dict[str, Any]) -> dict[str, Any]:
    """Reconcile declared spec endpoints against live proxy history when available."""
    spec_endpoints = snapshot["spec_endpoints"]
    if not spec_endpoints:
        return {
            "success": True,
            "total_spec": 0,
            "missing_count": 0,
            "missing": [],
            "note": "no API specification parsed for this scan",
        }
    crawled: list[tuple[str, str]] = []
    live = False
    try:
        from metis.tools.proxy.caido_api import list_sitemap_with_client
        from metis.tools.proxy.tools import _ctx_caido

        client = await _ctx_caido(ctx)
        if client is not None:
            page = 1
            while page <= 20:
                data = await list_sitemap_with_client(client, page=page, page_size=500)
                for entry in data.get("entries") or []:
                    request = entry.get("request") or {}
                    url = entry.get("url") or request.get("url") or ""
                    method = request.get("method") or entry.get("method") or "GET"
                    if url:
                        crawled.append((str(method).upper(), str(url)))
                if not data.get("has_more"):
                    break
                page += 1
            live = True
    except Exception:  # noqa: BLE001
        logger.debug("live sitemap unavailable for surface gaps", exc_info=True)

    gaps = compute_surface_gaps(spec_endpoints, crawled)
    gaps["success"] = True
    gaps["live_traffic_available"] = live
    if not live:
        gaps["note"] = (
            "proxy history unavailable — gaps computed against recorded routes only "
            "(treat as advisory)"
        )
        fallback = compute_surface_gaps(
            spec_endpoints,
            [(r["method"], r["url"]) for r in snapshot["routes"].values()],
        )
        gaps["missing"] = fallback["missing"][:50]
        gaps["missing_count"] = fallback["missing_count"]
    return gaps
