"""SPA Source Map Harvester and Code Reconstruction Engine.

Discovers, fetches, and parses JavaScript Source Maps (Source Map v3 spec) from
production bundles, recovering original TypeScript/JavaScript source trees, hidden
API routes, administrative endpoints, client schemas, and developer credentials.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from agents import RunContextWrapper, function_tool

from metis.tools.antibot.storage import get_cookie_header
from metis.tools.primitives.tools import add_primitive
from metis.tools.proxy import caido_api
from metis.tools.proxy.caido_api import get_origin_clearance_cookies
from metis.tools.proxy.tools import (
    _call as _caido_call,
)
from metis.tools.proxy.tools import (
    _ctx_caido,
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

_HTML_SCRIPT_SRC_REGEX = re.compile(
    r"""<script[^>]+src=["']([^"']+\.js(?:\?[^"']*)?)["']""",
    re.IGNORECASE,
)
_BUILD_MANIFEST_CHUNK_REGEX = re.compile(
    r"""["'](/_next/static/chunks/[^"']+\.js)["']""",
    re.IGNORECASE,
)

_STEALTH_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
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


_MAX_EXTRACTED_FILES = 300
_MAX_EXTRACTED_FILE_BYTES = 2 * 1024 * 1024


def _persist_unpacked_sources_to_workspace(
    source_url: str,
    sources: list[str],
    sources_content: list[str],
) -> tuple[str | None, int]:
    """Write unpacked first-party source map files into /workspace/.metis/sourcemaps/<host>/."""
    env_dir = os.environ.get("METIS_SOURCEMAP_DIR", "").strip()
    if env_dir:
        base_root = Path(env_dir)
    elif Path("/workspace").exists():
        base_root = Path("/workspace/.metis/sourcemaps")
    else:
        return None, 0

    host_raw = urlparse(source_url).netloc if source_url else "target"
    host_safe = re.sub(r"[^a-zA-Z0-9._-]", "_", host_raw or "target") or "target"
    target_dir = (base_root / host_safe).resolve()

    has_first_party = any(not _is_third_party_source(p) for p in sources)
    written = 0

    for idx, content in enumerate(sources_content):
        if written >= _MAX_EXTRACTED_FILES:
            break
        if idx >= len(sources) or not content or len(content) > _MAX_EXTRACTED_FILE_BYTES:
            continue
        raw_path = str(sources[idx] or "").replace("\\", "/")
        if has_first_party and _is_third_party_source(raw_path):
            continue

        cleaned = re.sub(r"^[a-zA-Z0-9+.-]+:///*", "", raw_path)
        parts = []
        for seg in cleaned.split("/"):
            if not seg or seg in (".", "..") or ":" in seg:
                continue
            safe_seg = re.sub(r'[<>:"|?*\x00-\x1f]', "_", seg)
            if safe_seg:
                parts.append(safe_seg)
        if not parts:
            parts = [f"source_{idx}.js"]

        dest_path = (target_dir / Path(*parts)).resolve()
        try:
            if not dest_path.is_relative_to(target_dir):
                continue
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_text(content, encoding="utf-8", errors="replace")
            written += 1
        except OSError:
            logger.debug("Skipping unwritable source map file %s", dest_path, exc_info=True)

    return (str(target_dir), written) if written > 0 else (None, 0)


async def _fetch_remote_content(
    client: Any,
    target_url: str,
) -> tuple[str | None, dict[str, str]]:
    """Fetch remote text content using Caido replay with automatic httpx fallback."""
    parsed = urlparse(target_url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return None, {}

    domain = parsed.hostname

    # Automatic clearance cookie rehydration
    cookie_str = get_cookie_header(domain)
    if not cookie_str:
        orig = get_origin_clearance_cookies(domain)
        if orig:
            cookie_str = "; ".join(f"{k}={v}" for k, v in orig.items())

    req_headers = {
        "Host": parsed.netloc,
        "User-Agent": _STEALTH_USER_AGENT,
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if cookie_str:
        req_headers["Cookie"] = cookie_str

    # 1. Primary path: Caido Replay if client available
    if client is not None:
        try:
            conn, raw_bytes = caido_api.build_raw_request(
                method="GET",
                url=target_url,
                headers=req_headers,
                body="",
            )
            rep = await _caido_call(
                client,
                lambda c: caido_api.replay_send_raw(c, raw=raw_bytes, connection=conn),
            )
            parsed_resp = (
                caido_api.parse_raw_response(rep.get("response_raw"), max_chars=30_000_000) or {}
            )
            if int(parsed_resp.get("status_code") or 0) == 200:
                body = str(parsed_resp.get("body") or "")
                resp_h = {
                    str(k).lower(): str(v) for k, v in (parsed_resp.get("headers") or {}).items()
                }
                return body, resp_h
        except Exception as exc:  # noqa: BLE001
            logger.debug("Caido replay fetch failed for %s: %s", target_url, exc)

    # 2. Resilient fallback: direct HTTPX client
    try:
        async with httpx.AsyncClient(
            verify=False,  # noqa: S501 # nosec B501
            timeout=15.0,
            follow_redirects=True,
            headers=req_headers,
        ) as http_client:
            resp = await http_client.get(target_url)
            if resp.status_code == 200:
                return resp.text, {k.lower(): v for k, v in resp.headers.items()}
    except Exception as exc:  # noqa: BLE001
        logger.debug("Direct HTTP fetch failed for %s: %s", target_url, exc)

    return None, {}


async def _fetch_and_parse_map(client: Any, map_url_or_data: str) -> dict[str, Any] | None:
    """Fetch external or data-URI source map."""
    if map_url_or_data.startswith("data:application/json;base64,"):
        b64_payload = map_url_or_data.split(",", 1)[1]
        try:
            decoded = base64.b64decode(b64_payload).decode("utf-8", errors="replace")
            return parse_sourcemap_json(decoded)
        except (ValueError, UnicodeDecodeError):
            logger.debug("Failed to decode base64 inline source map")
            return None

    content, _ = await _fetch_remote_content(client, map_url_or_data)
    if content:
        return parse_sourcemap_json(content)
    return None


async def _harvest_from_single_script(
    client: Any,
    script_url: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Inspect a JS script URL: fetches the code, extracts sourceMappingURL, and fetches map."""
    if script_url.endswith(".map"):
        map_data = await _fetch_and_parse_map(client, script_url)
        return map_data, script_url

    # 1. Fetch script content to read the real sourceMappingURL comment or header
    js_content, headers = await _fetch_remote_content(client, script_url)
    if not js_content:
        # Fallback to direct .map probe if JS fetch failed
        fallback_map_url = f"{script_url}.map"
        map_data = await _fetch_and_parse_map(client, fallback_map_url)
        return map_data, fallback_map_url

    # Check for SourceMap / X-SourceMap HTTP response headers
    header_map_url = headers.get("sourcemap") or headers.get("x-sourcemap")
    target_map_url: str | None = None
    if header_map_url:
        target_map_url = urljoin(script_url, header_map_url)

    # If no header, extract from JS body
    if not target_map_url:
        target_map_url = extract_sourcemap_url_from_js(js_content, script_url)

    if target_map_url:
        map_data = await _fetch_and_parse_map(client, target_map_url)
        if map_data is not None:
            return map_data, target_map_url

    # Fallback probe
    fallback_map_url = f"{script_url}.map"
    if target_map_url != fallback_map_url:
        map_data = await _fetch_and_parse_map(client, fallback_map_url)
        if map_data is not None:
            return map_data, fallback_map_url

    return None, None


def _extract_script_urls_from_html(html: str, base_url: str) -> list[str]:
    """Discover frontend script bundle URLs from HTML landing page or manifest chunks."""
    found: list[str] = []
    for m in _HTML_SCRIPT_SRC_REGEX.finditer(html):
        src = m.group(1).strip()
        full_url = urljoin(base_url, src)
        if full_url not in found:
            found.append(full_url)

    for m in _BUILD_MANIFEST_CHUNK_REGEX.finditer(html):
        src = m.group(1).strip()
        full_url = urljoin(base_url, src)
        if full_url not in found:
            found.append(full_url)

    return found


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
    map_url = extract_sourcemap_url_from_js(body_text, full_req_url)
    if map_url:
        map_data = await _fetch_and_parse_map(client, map_url)
        return map_data, map_url
    return None, None


@function_tool(timeout=120)
async def harvest_source_maps(
    ctx: RunContextWrapper,
    request_id: str | None = None,
    script_url: str | None = None,
    target_url: str | None = None,
    url: str | None = None,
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
        target_url: Optional web application page URL to discover and inspect script bundles.
        url: Alias for script_url or target_url.
        raw_source_map: Optional raw Source Map v3 JSON string to parse directly.
    """
    input_url = (script_url or target_url or url or "").strip()
    map_data: dict[str, Any] | None = None
    resolved_map_url: str | None = None
    discovered_maps: list[dict[str, Any]] = []

    # 1. Direct raw JSON string parse
    if raw_source_map:
        map_data = parse_sourcemap_json(raw_source_map)

    caido = await _ctx_caido(ctx)

    # 2. Caido request_id resolution
    if map_data is None and request_id and caido is not None:
        map_data, resolved_map_url = await _resolve_from_caido_request(caido, request_id)

    # 3. URL-based resolution
    if map_data is None and input_url:
        parsed_in = urlparse(input_url)
        path_lower = parsed_in.path.lower()

        # Is it a direct .map or .js file?
        if path_lower.endswith((".map", ".js", ".mjs", ".ts", ".tsx")):
            map_data, resolved_map_url = await _harvest_from_single_script(caido, input_url)
        else:
            # It's an HTML page or root URL: discover script tags and scan bundles
            html_content, _ = await _fetch_remote_content(caido, input_url)
            if html_content:
                script_urls = _extract_script_urls_from_html(html_content, input_url)
                for s_url in script_urls[:15]:
                    found_map, m_url = await _harvest_from_single_script(caido, s_url)
                    if found_map is not None:
                        discovered_maps.append({"map": found_map, "url": m_url})

                if discovered_maps:
                    # Select the richest source map as primary
                    discovered_maps.sort(
                        key=lambda d: len(d["map"].get("sources") or []),
                        reverse=True,
                    )
                    map_data = discovered_maps[0]["map"]
                    resolved_map_url = discovered_maps[0]["url"]

    if map_data is None:
        return json.dumps(
            {
                "success": False,
                "error": "No valid Source Map v3 found or map endpoint unreachable.",
                "attempted_url": resolved_map_url or input_url or None,
                "guidance": (
                    "Ensure target serves .js.map files. You can pass a specific .js URL, "
                    "a .js.map URL, the main HTML page URL, or a Caido request_id."
                ),
            },
            ensure_ascii=False,
            default=str,
        )

    # Process all discovered maps (or primary map)
    all_maps = [d["map"] for d in discovered_maps] if discovered_maps else [map_data]
    total_sources_list: list[str] = []
    total_content_list: list[str] = []

    for m in all_maps:
        total_sources_list.extend(str(s) for s in (m.get("sources") or []))
        total_content_list.extend(str(c) for c in (m.get("sourcesContent") or []))

    routes, admin_routes, secrets = _scan_routes_and_secrets(total_sources_list, total_content_list)
    dom_sinks, pm_handlers = _scan_source_client_vulnerabilities(
        total_sources_list, total_content_list
    )
    extracted_dir, extracted_count = _persist_unpacked_sources_to_workspace(
        resolved_map_url or input_url or "", total_sources_list, total_content_list
    )

    try:
        from metis.tools.proxy.tools import _record_client_xss_primitives  # noqa: PLC0415

        _record_client_xss_primitives(dom_sinks, pm_handlers, resolved_map_url or "source_map")
    except Exception:  # noqa: BLE001
        logger.debug("Failed to record source map client XSS primitives", exc_info=True)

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
            "total_maps_unpacked": len(all_maps),
            "total_sources": len(total_sources_list),
            "sources_sample": total_sources_list[:40],
            "has_sources_content": len(total_content_list) > 0,
            "extracted_workspace_dir": extracted_dir,
            "extracted_files_count": extracted_count,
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
                f"Source map harvested: {len(total_sources_list)} source files recovered across "
                f"{len(all_maps)} map(s), {len(routes)} API routes ({len(admin_routes)} admin/internal), "
                f"{len(secrets)} potential secrets, {len(dom_sinks)} DOM XSS sinks, "
                f"{len(pm_handlers)} postMessage handlers identified."
            ),
        },
        ensure_ascii=False,
        default=str,
    )
