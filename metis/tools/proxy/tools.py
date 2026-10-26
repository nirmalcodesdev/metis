"""Caido proxy host-side @function_tool wrappers around caido_api.py."""

from __future__ import annotations

import asyncio
import dataclasses
import functools
import json
import logging
import re
import urllib.parse
from dataclasses import is_dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal

from agents import RunContextWrapper, function_tool
from caido_sdk_client import BaseError

from metis.runtime.caido_handle import CaidoBootstrapHandle
from metis.tools.nullish import clean_optional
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
        replay["diff_from_baseline"] = caido_api.compute_response_diff(
            baseline_parsed,
            replay_parsed,
            mods,
        )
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
        r"""(?:"|'|`)(/(?:api|v[0-9]+|rest|graphql|auth|users|admin|internal|webhook|v1|v2|v3|oauth|public)[a-zA-Z0-9_\-./?=&%#]*)["'`]"""
    ),
    re.compile(
        r"""(?:"|'|`)(/(?:[a-zA-Z0-9_\-]+/){1,}[a-zA-Z0-9_\-]+(?:\.[a-zA-Z0-9]+)?)["'`]"""
    ),
    re.compile(
        r"""(?:path|page|url|endpoint|route)\s*[:=]\s*["'`](/[a-zA-Z0-9_\-./?=&%#]*)["'`]"""
    ),
]

_SECRET_PATTERN = re.compile(
    r"""(?:api[_-]?key|secret|token|bearer|access[_-]?token|auth[_-]?token)\s*[:=]\s*['"]([a-zA-Z0-9_\-./+=]{16,})['"]""",
    re.IGNORECASE,
)

_PARAM_PATTERNS = [
    re.compile(r"""[?&]([a-zA-Z0-9_\-]{2,32})="""),
    re.compile(
        r"""\b(?:searchParams|params|url|query|req|request|\w+)\.get\(['"]([a-zA-Z0-9_\-]{2,32})['"]\)"""
    ),
]


def _scan_js_endpoints(content: str, base_url: str | None) -> list[str]:
    discovered: set[str] = set()
    for pattern in _ENDPOINT_PATTERNS:
        for match in pattern.finditer(content):
            ep = match.group(1).strip().rstrip(".,;)}]'\"`")
            if ep.startswith("//") or not ep.startswith("/"):
                continue
            if any(ep.lower().endswith(ext) for ext in _STATIC_EXTENSIONS):
                continue
            if len(ep) < 3 or len(ep) > 200:
                continue
            if base_url:
                ep = urllib.parse.urljoin(base_url, ep)
            discovered.add(ep)
    return sorted(discovered)[:200]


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
    ignored = ("undefined", "null", "bearer", "example", "placeholder", "xxx")
    for match in _SECRET_PATTERN.finditer(content):
        val = match.group(1).strip()
        val_lower = val.lower()
        if any(ign in val_lower for ign in ignored):
            continue
        masked = f"{val[:4]}...{val[-4:]}" if len(val) >= 8 else "***"
        secrets.append({"type": "token_or_secret", "masked_preview": masked, "length": len(val)})
        if len(secrets) >= 10:
            break
    return secrets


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
            resp = caido_api.parse_raw_response(result.response.raw)
            content = resp.get("body") or result.response.raw.decode("utf-8", errors="replace")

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
        params = _scan_js_params(content)
        secrets = _scan_js_secrets(content)

        return json.dumps(
            {
                "success": True,
                "total_endpoints": len(endpoints),
                "endpoints": endpoints,
                "total_parameters": len(params),
                "parameters": params,
                "potential_secrets": secrets,
            },
            ensure_ascii=False,
            default=str,
        )
    except Exception as exc:  # noqa: BLE001
        return _err("extract_endpoints_from_js", exc)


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
)


def _extract_fuzz_anomalies(
    probe_results: list[dict[str, Any]],
    base_status: int,
    base_body: str,
    request_id: str,
) -> list[dict[str, Any]]:
    """Detect injection anomalies and error disclosures from fuzzing probe results."""
    anomalies: list[dict[str, Any]] = []
    for item in probe_results:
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
        if v_class == "ssti" and "6776" in p_body and "6776" not in base_body:
            anomalies.append(
                {
                    "vulnerability_class": "ssti",
                    "confidence": "high",
                    "payload": payload_str,
                    "request_id": item.get("request_id"),
                    "indicator": "Mathematical 77*88 evaluated to 6776 in response",
                    "diff": {
                        "status_code": item["status_code"],
                        "length_delta": diff.get("length_delta"),
                    },
                }
            )

        # 3. Command Injection canary
        if (
            v_class == "cmd_injection"
            and "metis_probe_8472" in p_body
            and "metis_probe_8472" not in base_body
        ):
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

        # 4. LFI / Path Traversal signatures
        if v_class == "lfi":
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

        # 5. XSS unencoded reflection
        if (
            v_class == "xss"
            and "'><metis_xss_probe>" in p_body
            and "'><metis_xss_probe>" not in base_body
        ):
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

    # Check for boolean-blind differential pairs (1=1 vs 1=2)
    b_true = next((x for x in probe_results if x["probe"]["payload"] == "1' AND '1'='1"), None)
    b_false = next((x for x in probe_results if x["probe"]["payload"] == "1' AND '1'='2"), None)
    if b_true and b_false:
        sim_true = (b_true.get("diff") or {}).get("body_similarity_ratio", 1.0)
        sim_false = (b_false.get("diff") or {}).get("body_similarity_ratio", 1.0)
        stat_true = b_true.get("status_code")
        stat_false = b_false.get("status_code")
        if (sim_true >= 0.88 and sim_false <= 0.75) or (
            stat_true == base_status and stat_false != stat_true
        ):
            anomalies.append(
                {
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
            )

    return anomalies


@function_tool(timeout=120)
async def fuzz_parameter(
    ctx: RunContextWrapper,
    request_id: str,
    parameter_name: str,
    parameter_location: str = "query",
    vulnerability_classes: list[str] | None = None,
) -> str:
    """Fuzz an HTTP parameter with high-signal differential & error-triggering probes.

    Executes 15-20 specialized probes sequentially through Caido and automatically
    detects database syntax errors, SSTI mathematical evaluation, command injection
    canaries, LFI signatures, boolean-blind divergences, and XSS reflections.

    Args:
        request_id: ID of the baseline request from ``list_requests``.
        parameter_name: Name of the parameter to test (e.g. ``id``, ``user``, ``search``).
        parameter_location: Where the parameter lives (``query``, ``body``, or ``json``).
            Default ``query``.
        vulnerability_classes: Optional list of vulnerability types to target (e.g.
            ``["sqli", "ssti", "cmd_injection", "lfi", "xss"]``). Defaults to all.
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

        target_vulns = set(
            vulnerability_classes or ["sqli", "ssti", "cmd_injection", "lfi", "xss"]
        )
        active_probes = [p for p in _FUZZ_PROBES if p["vulnerability"] in target_vulns]

        probe_results: list[dict[str, Any]] = []
        for probe_item in active_probes:
            payload_val = probe_item["payload"]
            mods: dict[str, Any] = {}
            if parameter_location == "body":
                mods["params"] = {parameter_name: payload_val}
                mods["transmute_zone"] = "form"
            elif parameter_location == "json":
                mods["params"] = {parameter_name: payload_val}
                mods["transmute_zone"] = "json"
            else:
                mods["params"] = {parameter_name: payload_val}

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
            diff = caido_api.compute_response_diff(baseline_parsed, parsed_resp, mods)
            probe_results.append(
                {
                    "probe": probe_item,
                    "request_id": replay_res.get("request_id"),
                    "session_id": replay_res.get("session_id"),
                    "status_code": int(parsed_resp.get("status_code") or 0),
                    "body": str(parsed_resp.get("body") or ""),
                    "length": int(parsed_resp.get("length") or 0),
                    "diff": diff,
                }
            )

        anomalies = _extract_fuzz_anomalies(
            probe_results,
            base_status=base_status,
            base_body=base_body,
            request_id=request_id,
        )

        return {
            "success": True,
            "target_parameter": parameter_name,
            "parameter_location": parameter_location,
            "baseline_status_code": base_status,
            "baseline_length": len(base_body),
            "total_probes_evaluated": len(probe_results),
            "anomalies_detected": anomalies,
            "summary": (
                f"Fuzzing completed: {len(anomalies)} high-signal anomal(ies) detected across "
                f"{len(probe_results)} probes."
            ),
        }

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
