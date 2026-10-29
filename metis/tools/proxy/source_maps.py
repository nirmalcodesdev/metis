"""SPA Source Map Harvester and Code Reconstruction Engine.

Discovers, fetches, and parses JavaScript Source Maps (Source Map v3 spec) from
production bundles, recovering original TypeScript/JavaScript source trees, hidden
API routes, administrative endpoints, client schemas, and developer credentials.
"""

from __future__ import annotations

import base64
import json
import logging
import re
from typing import Any
from urllib.parse import urljoin, urlparse

from agents import RunContextWrapper, function_tool

from metis.tools.primitives.tools import add_primitive
from metis.tools.proxy import caido_api
from metis.tools.proxy.tools import (
    _call as _caido_call,
)
from metis.tools.proxy.tools import (
    _ctx_client,
    _scan_dom_xss_sinks,
    _scan_postmessage_handlers,
)


logger = logging.getLogger(__name__)

_SOURCE_MAP_URL_REGEX = re.compile(
    r"(?://|/\*)#\s*sourceMappingURL=([^\s\'\"]+)(?:\s*\*\/)?",
    re.IGNORECASE,
)

_ROUTE_REGEX = re.compile(
    r"""(?:["'`])((?:/api/|/v[1-9]/|/admin/|/internal/|/graphql)[^"'`\s]+)(?:["'`])""",
    re.IGNORECASE,
)

_SECRET_REGEXES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Stripe API Key", re.compile(r"(?:sk|pk)_(?:test|live)_[0-9a-zA-Z]{24,}")),
    ("Bearer / JWT Token", re.compile(r"Bearer\s+ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+")),
    ("Generic API Key", re.compile(r"""(?:api_key|apiKey|secret)[\s:='"]+([A-Za-z0-9_\-]{20,})""")),
)


def extract_sourcemap_url_from_js(js_code: str, base_script_url: str = "") -> str | None:
    """Find sourceMappingURL comment or Data URI in JavaScript code."""
    matches = _SOURCE_MAP_URL_REGEX.findall(js_code)
    if not matches:
        return f"{base_script_url}.map" if base_script_url else None

    target = str(matches[-1]).strip()
    if target.startswith("data:application/json;base64,"):
        return target
    if base_script_url and not target.startswith(("http://", "https://")):
        return urljoin(base_script_url, target)
    return target


def parse_sourcemap_json(raw_map: str) -> dict[str, Any] | None:
    """Parse and validate Source Map v3 JSON format."""
    try:
        data = json.loads(raw_map)
        if isinstance(data, dict) and data.get("version") in {3, "3"}:
            return data
    except (json.JSONDecodeError, UnicodeDecodeError):
        pass
    return None


_IGNORED_SOURCE_PREFIXES = (
    "node_modules/",
    "/node_modules/",
    "webpack:///node_modules/",
    "webpack:///[external]",
    "~/node_modules/",
    "vendor/",
    "/vendor/",
    "../node_modules/",
)


def _is_third_party_source(path: str) -> bool:
    norm = path.lower().replace("\\", "/")
    return any(prefix in norm for prefix in _IGNORED_SOURCE_PREFIXES)


def _scan_routes_and_secrets(
    sources: list[str],
    sources_content: list[str],
) -> tuple[list[str], list[str], list[dict[str, str]]]:
    """Scan recovered source files for API routes, admin paths, and hardcoded secrets."""
    routes: set[str] = set()
    admin_routes: set[str] = set()
    secrets: list[dict[str, str]] = []

    admin_tokens = ("/admin", "admin.", "/internal", "/manage")
    has_first_party = any(not _is_third_party_source(p) for p in sources)

    for path in sources:
        if has_first_party and _is_third_party_source(path):
            continue
        if any(token in path.lower() for token in admin_tokens):
            admin_routes.add(path)

    for i, content in enumerate(sources_content):
        src_path = sources[i] if i < len(sources) else "unknown"
        if not content:
            continue
        if has_first_party and _is_third_party_source(src_path):
            continue

        for r_match in _ROUTE_REGEX.findall(content):
            clean_r = r_match.split("?", 1)[0].split("#", 1)[0].rstrip("/")
            if len(clean_r) > 4:
                routes.add(clean_r)
                if "/admin" in clean_r.lower() or "/internal" in clean_r.lower():
                    admin_routes.add(clean_r)

        for sec_name, sec_regex in _SECRET_REGEXES:
            for m in sec_regex.finditer(content):
                snippet = m.group(0)[:60]
                secrets.append({"type": sec_name, "file": src_path, "match": snippet})

    return sorted(routes), sorted(admin_routes), secrets[:25]


def _scan_source_client_vulnerabilities(
    sources: list[str],
    sources_content: list[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Scan recovered source files for client DOM XSS sinks and insecure postMessage handlers."""
    dom_sinks: list[dict[str, Any]] = []
    postmessage_handlers: list[dict[str, Any]] = []
    has_first_party = any(not _is_third_party_source(p) for p in sources)

    for i, content in enumerate(sources_content):
        src_path = sources[i] if i < len(sources) else "unknown"
        if not content:
            continue
        if has_first_party and _is_third_party_source(src_path):
            continue

        for sink in _scan_dom_xss_sinks(content):
            sink_copy = dict(sink)
            sink_copy["file"] = src_path
            dom_sinks.append(sink_copy)
            if len(dom_sinks) >= 25:
                break

        for pm in _scan_postmessage_handlers(content):
            pm_copy = dict(pm)
            pm_copy["file"] = src_path
            postmessage_handlers.append(pm_copy)
            if len(postmessage_handlers) >= 20:
                break

        if len(dom_sinks) >= 25 and len(postmessage_handlers) >= 20:
            break

    return dom_sinks, postmessage_handlers


async def _fetch_url_via_caido(caido_client: Any, target_url: str) -> str | None:
    """Fetch remote content via Caido replay engine."""
    parsed = urlparse(target_url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return None

    components: dict[str, Any] = {
        "method": "GET",
        "path": f"{parsed.path or '/'}{'?' + parsed.query if parsed.query else ''}",
        "headers": {
            "Host": parsed.netloc,
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Metis/SourceMapHarvester",
            "Accept": "application/json, text/plain, */*",
        },
        "body": "",
    }
    conn, raw_bytes = caido_api.build_raw_request(
        method="GET",
        url=target_url,
        headers=components["headers"],
        body="",
    )
    rep = await caido_api.replay_send_raw(caido_client, raw=raw_bytes, connection=conn)
    parsed_resp = (
        caido_api.parse_raw_response(rep.get("response_raw"), max_chars=30_000_000) or {}
    )
    if int(parsed_resp.get("status_code") or 0) == 200:
        return str(parsed_resp.get("body") or "")
    return None


async def _resolve_from_caido_request(
    client: Any,
    request_id: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Retrieve response from Caido and detect inline map or target map URL."""
    caido_res = await _caido_call(
        client,
        lambda c: caido_api.get_request_with_client(c, request_id, part="response"),
    )
    if caido_res is None or not caido_res.response or not caido_res.response.raw:
        return None, None

    parsed_resp = (
        caido_api.parse_raw_response(caido_res.response.raw, max_chars=30_000_000) or {}
    )
    body_text = str(parsed_resp.get("body") or "")
    map_data = parse_sourcemap_json(body_text)
    if map_data is not None:
        return map_data, None

    full_req_url = caido_api.full_url_from_components(
        caido_res.request,
        caido_api.parse_raw_request(caido_res.request.raw.decode("utf-8", errors="replace")),
        {},
    )
    return None, extract_sourcemap_url_from_js(body_text, full_req_url)


async def _fetch_resolved_map(
    client: Any,
    resolved_url: str,
) -> dict[str, Any] | None:
    """Fetch external or data-URI source map."""
    if resolved_url.startswith("data:application/json;base64,"):
        b64_payload = resolved_url.split(",", 1)[1]
        try:
            decoded = base64.b64decode(b64_payload).decode("utf-8", errors="replace")
            return parse_sourcemap_json(decoded)
        except (ValueError, UnicodeDecodeError):
            logger.debug("Failed to decode base64 inline source map")
            return None

    if client is not None:
        fetched = await _caido_call(client, lambda c: _fetch_url_via_caido(c, resolved_url))
        if fetched:
            return parse_sourcemap_json(fetched)

    return None


@function_tool(timeout=120)
async def harvest_source_maps(
    ctx: RunContextWrapper,
    request_id: str | None = None,
    script_url: str | None = None,
    raw_source_map: str | None = None,
) -> str:
    """Harvest and unpack JavaScript Source Maps (.js.map) to reconstruct full frontend source.

    Recovers unminified TypeScript/JavaScript source files, internal React/Next.js/Vue component
    code, unlinked administrative routes, backend DTO schemas, and hardcoded API tokens from
    production source maps. Discovered administrative routes are automatically recorded as
    shadow API exploit primitives.

    Args:
        ctx: Agent run context containing Caido client.
        request_id: Optional ID of a captured JS or map response from ``list_requests``.
        script_url: Optional remote URL of JavaScript file or source map to fetch.
        raw_source_map: Optional raw Source Map v3 JSON string to parse directly.
    """
    map_data: dict[str, Any] | None = None
    resolved_map_url: str | None = None

    if raw_source_map:
        map_data = parse_sourcemap_json(raw_source_map)

    client = await _ctx_client(ctx)

    if map_data is None and request_id and client is not None:
        map_data, resolved_map_url = await _resolve_from_caido_request(client, request_id)

    if map_data is None and script_url and not resolved_map_url:
        resolved_map_url = (
            script_url if script_url.endswith(".map")
            else extract_sourcemap_url_from_js("", script_url)
        )

    if map_data is None and resolved_map_url:
        map_data = await _fetch_resolved_map(client, resolved_map_url)

    if map_data is None:
        return json.dumps(
            {
                "success": False,
                "error": "No valid Source Map v3 found or map endpoint unreachable.",
                "attempted_url": resolved_map_url,
            },
            ensure_ascii=False,
            default=str,
        )

    sources = [str(s) for s in (map_data.get("sources") or [])]
    sources_content = [str(c) for c in (map_data.get("sourcesContent") or [])]
    routes, admin_routes, secrets = _scan_routes_and_secrets(sources, sources_content)
    dom_sinks, pm_handlers = _scan_source_client_vulnerabilities(sources, sources_content)

    if admin_routes:
        try:
            add_primitive(
                primitive_type="shadow_api_endpoint",
                value=admin_routes[0],
                source_surface=resolved_map_url or "source_map",
                description=f"Discovered administrative route from source map: {admin_routes[0]}",
            )
        except Exception:
            logger.exception("Failed to add shadow API primitive")

    return json.dumps(
        {
            "success": True,
            "source_map_url": resolved_map_url,
            "version": map_data.get("version"),
            "total_sources": len(sources),
            "sources_sample": sources[:40],
            "has_sources_content": len(sources_content) > 0,
            "routes_discovered_count": len(routes),
            "routes_discovered": routes[:60],
            "admin_routes_count": len(admin_routes),
            "admin_routes": admin_routes[:40],
            "secrets_detected_count": len(secrets),
            "secrets_detected": secrets,
            "dom_xss_sinks_count": len(dom_sinks),
            "dom_xss_sinks": dom_sinks,
            "postmessage_handlers_count": len(pm_handlers),
            "postmessage_handlers": pm_handlers,
            "summary": (
                f"Source map harvested: {len(sources)} source files recovered, "
                f"{len(routes)} API routes ({len(admin_routes)} admin/internal), "
                f"{len(secrets)} potential secrets, {len(dom_sinks)} DOM XSS sinks, "
                f"{len(pm_handlers)} postMessage handlers identified."
            ),
        },
        ensure_ascii=False,
        default=str,
    )
