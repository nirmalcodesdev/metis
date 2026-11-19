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

from metis.runtime.caido_handle import CaidoBootstrapHandle, SharedCaidoClient
from metis.tools.nullish import clean_optional
from metis.tools.primitives.tools import add_primitive
from metis.tools.proxy import caido_api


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
# connected"). Every host-side proxy call runs through SharedCaidoClient.call,
# which serializes on one lock and reconnects after a sidecar restart: reads
# retry once on the healed client; mutations re-raise instead of re-applying.


async def _ctx_caido(ctx: RunContextWrapper | None) -> SharedCaidoClient | None:
    """Resolve the scan's shared Caido client holder from the run context."""
    if ctx is None:
        return None
    inner: dict[str, Any] = (
        ctx.context if hasattr(ctx, "context") and isinstance(ctx.context, dict) else {}
    )
    caido: SharedCaidoClient | CaidoBootstrapHandle | Client | None = inner.get("caido_client")
    if isinstance(caido, CaidoBootstrapHandle):
        try:
            return await caido.get()
        except Exception:  # noqa: BLE001
            logger.warning("Caido bootstrap failed; proxy tools unavailable", exc_info=True)
            return None
    if isinstance(caido, SharedCaidoClient):
        return caido
    if caido is not None:
        # Legacy/test wiring: a raw SDK client stored directly in the context.
        # Wrap it so every tool sees the same serialized call surface; there is
        # no reconnect because we did not create this client.
        return SharedCaidoClient(caido)
    return None


async def _call[T](
    caido: SharedCaidoClient,
    fn: Callable[[Client], Awaitable[T]],
    *,
    idempotent: bool = True,
) -> T:
    """Run ``fn`` against the shared client, serialized through its lock.

    ``idempotent=False`` marks calls with target-visible side effects
    (replay dispatch, scope mutations): the shared client still heals after a
    transport death, but the call is re-raised instead of retried so the
    effect is never applied twice.
    """
    return await caido.call(fn, idempotent=idempotent)


def _proxy_health_hint(ctx: RunContextWrapper | None) -> dict[str, Any] | None:
    """Non-blocking proxy-health advisory from the run context, or None.

    Resolves the shared client holder without awaiting the bootstrap (at scan
    start there is nothing to report anyway) so tool results never stall on it.
    """
    if ctx is None:
        return None
    inner: dict[str, Any] = (
        ctx.context if hasattr(ctx, "context") and isinstance(ctx.context, dict) else {}
    )
    caido: SharedCaidoClient | CaidoBootstrapHandle | Client | None = inner.get("caido_client")
    if isinstance(caido, SharedCaidoClient):
        return caido.health_hint()
    if isinstance(caido, CaidoBootstrapHandle):
        shared = caido.peek()
        if shared is not None:
            return shared.health_hint()
    return None


def _proxy_health_advisory(
    fn: Callable[..., Awaitable[str]],
) -> Callable[..., Awaitable[str]]:
    """Append a ``proxy_health`` advisory to a tool's JSON result when unstable.

    Healthy runs return the payload byte-for-byte unchanged — the field only
    appears once the sidecar restarted inside the recent window, so agents
    react to real instability (re-run failed sweeps, throttle bulk load) in
    real time instead of relying on static load rules.
    """

    @functools.wraps(fn)
    async def wrapper(ctx: RunContextWrapper, *args: Any, **kwargs: Any) -> str:
        result = await fn(ctx, *args, **kwargs)
        hint = _proxy_health_hint(ctx)
        if hint is None or not isinstance(result, str):
            return result
        try:
            payload = json.loads(result)
        except (json.JSONDecodeError, ValueError):
            return result
        if isinstance(payload, dict) and "proxy_health" not in payload:
            payload["proxy_health"] = hint
            return json.dumps(payload, ensure_ascii=False, default=str)
        return result

    return wrapper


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

    caido = await _ctx_caido(ctx)
    if caido is None:
        raise RuntimeError("Caido client is not available")

    # Request IDs are not an HTTPQL field, so each one is resolved by id. Only
    # the id is selected: pulling the raw request and response bodies just to
    # learn whether a row exists is what made this time out on busy projects.
    existing: set[str] = set()
    for request_id in request_ids:
        for attempt in range(1, _REQUEST_EXISTS_ATTEMPTS + 1):
            try:
                exists = await _call(
                    caido,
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


@function_tool(timeout=60, strict_mode=False)
@_proxy_health_advisory
async def repair_proxy_project(ctx: RunContextWrapper) -> str:
    """Repair the Caido proxy when it reports no project, a DB error, or empty traffic.

    Use this when proxy tools fail with a message like "no project selected",
    "database error", "database is locked", or when a site map that should
    hold captured traffic suddenly comes back empty. The client re-selects the
    scan's existing project (keeping every captured exchange and
    ``http_exchange_ids`` evidence), and only creates a fresh project when the
    old one is genuinely gone. Most proxy calls repair themselves now; call
    this when you want to confirm the proxy state explicitly or after a run of
    proxy errors.

    Args:
        ctx: SDK run context.

    Returns:
        JSON string with the selected project id and whether it was re-selected
        or recreated.
    """
    caido = await _ctx_caido(ctx)
    if caido is None:
        return json.dumps(
            {
                "success": False,
                "error": "Caido proxy is not available in this run context.",
            },
            ensure_ascii=False,
            default=str,
        )

    # 1. Proactively purge dead or hanging upstream proxies from Caido so traffic is not blackholed
    upstream_purged = False
    try:
        from metis.tools.proxy_manager.engine import get_proxy_manager  # noqa: PLC0415

        mgr = get_proxy_manager()
        if caido.base_url:
            mgr.caido_base_url = caido.base_url
        if mgr.enabled:
            test_res = mgr.test_connection()
            if not test_res.get("success"):
                logger.warning(
                    "repair_proxy_project: upstream proxy test failed (%s). Disabling upstream proxy.",
                    test_res.get("error"),
                )
                mgr.disable()
                upstream_purged = True
        else:
            sync_res = caido_api.sync_caido_upstream_proxy(
                enabled=False, caido_base_url=caido.base_url
            )
            if sync_res.get("synced"):
                upstream_purged = True
    except Exception as exc:  # noqa: BLE001
        logger.debug("Upstream proxy purge during repair failed: %s", exc)

    # 2. Check container sidecar process if session is available
    inner = ctx.context if hasattr(ctx, "context") and isinstance(ctx.context, dict) else {}
    sess = inner.get("sandbox_session") or inner.get("session")
    container_sidecar_alive: bool | None = None
    if sess is not None and hasattr(sess, "exec"):
        try:
            pgrep_res = await sess.exec("pgrep", "-f", "caido-cli", timeout=5)
            container_sidecar_alive = pgrep_res.ok()
        except Exception:  # noqa: BLE001, S110
            pass

    # 3. Perform project repair with force_reconnect=True so dead client transports are rebuilt
    before = caido.project_id
    repaired = await caido.repair_project(force_reconnect=True)
    if repaired is None:
        # Give supervisor a brief moment if in-flight restart, then retry once
        await asyncio.sleep(1.0)
        repaired = await caido.repair_project(force_reconnect=True)

    if repaired is None:
        return json.dumps(
            {
                "success": False,
                "error": (
                    "Could not restore a Caido project. The proxy sidecar may still "
                    "be restarting — retry in a few seconds; if it persists, proxy "
                    "capture is unavailable and evidence-based finding checks will "
                    "fail. Continue testing and record evidence in notes."
                ),
                "project_id_before": before,
                "container_sidecar_alive": container_sidecar_alive,
                "upstream_purged": upstream_purged,
            },
            ensure_ascii=False,
            default=str,
        )

    return json.dumps(
        {
            "success": True,
            "project_id": repaired,
            "project_id_before": before,
            "outcome": "reselected" if repaired == before else "recreated",
            "container_sidecar_alive": container_sidecar_alive,
            "upstream_purged": upstream_purged,
            "message": (
                "Caido proxy project restored. Captured traffic is available again; "
                "re-run any sweep that failed while the project was unavailable."
            ),
        },
        ensure_ascii=False,
        default=str,
    )


@function_tool(timeout=120)
@_proxy_health_advisory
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
    caido = await _ctx_caido(ctx)
    if caido is None:
        return _no_client()

    httpql_filter = clean_optional(httpql_filter)
    after = clean_optional(after)
    scope_id = clean_optional(scope_id)

    try:
        connection = await _call(
            caido,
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
@_proxy_health_advisory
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
    caido = await _ctx_caido(ctx)
    if caido is None:
        return _no_client()

    try:
        result = await _call(
            caido,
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
@_proxy_health_advisory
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
    caido = await _ctx_caido(ctx)
    if caido is None:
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
            recovered.setdefault("target_origin", full_url)
            return recovered
        replay["diff_from_baseline"] = diff
        replay["target_origin"] = full_url
        return replay

    try:
        replay = await _call(caido, _do, idempotent=False)
        if replay is None:
            return json.dumps(
                {"success": False, "error": f"Request {request_id} not found"},
                ensure_ascii=False,
                default=str,
            )
        target_unresponsive = await _record_replay_liveness(ctx, replay)
        return _format_replay_tool_result(replay, target_unresponsive=target_unresponsive)
    except Exception as exc:  # noqa: BLE001
        return _err("repeat_request", exc)


_REPLAY_LIVENESS_THRESHOLD = 5
_REPLAY_LIVENESS_STATE: dict[int, dict[str, Any]] = {}


async def _record_replay_liveness(ctx: RunContextWrapper, replay: dict[str, Any]) -> bool:
    """Track consecutive zero-response proxy replays via TargetHealthMonitor."""
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    coordinator = inner.get("coordinator")
    agent_id = inner.get("agent_id")
    origin = str(replay.get("target_origin") or "")

    response = caido_api.parse_raw_response(replay.get("response_raw"))
    status_code = int((response or {}).get("status_code") or 0)
    is_valid_http = replay.get("status") == "DONE" and status_code > 0

    monitor = getattr(coordinator, "health_monitor", None) if coordinator is not None else None
    if coordinator is not None and monitor is not None:
        if is_valid_http:
            await monitor.record_success(origin, status_code=status_code)
            if getattr(coordinator, "target_outage_paused", False):
                await coordinator.resume_target_outage(origin)
            return False
        state, newly_unresponsive = await monitor.record_failure(
            origin,
            status_code=status_code,
            error=str(replay.get("error") or "") or None,
        )
        if state != "unresponsive":
            return False
        if newly_unresponsive and hasattr(coordinator, "trigger_target_outage_pause"):
            await coordinator.trigger_target_outage_pause(origin)
            parent_of = getattr(coordinator, "parent_of", None)
            root_id = next(
                (str(aid) for aid, pid in parent_of.items() if pid is None),
                None,
            ) if isinstance(parent_of, dict) else None
            if root_id is not None and root_id != agent_id and hasattr(coordinator, "send"):
                await coordinator.send(
                    root_id,
                    {
                        "from": str(agent_id or "proxy"),
                        "type": "target_unresponsive",
                        "priority": "high",
                        "content": (
                            f"[Target Unresponsive] Consecutive proxy replays to {origin or 'target'} "
                            "failed with no HTTP response. Solvers are paused while recovery is probed; "
                            "stop non-DoS sibling solvers via stop_agent if a DoS wedged the target."
                        ),
                    },
                )
        return True

    key = id(coordinator) if coordinator is not None else 0
    state_dict = _REPLAY_LIVENESS_STATE.setdefault(key, {"streak": 0, "notified": False})
    if is_valid_http:
        state_dict["streak"] = 0
        state_dict["notified"] = False
        return False
    state_dict["streak"] += 1
    return bool(state_dict["streak"] >= _REPLAY_LIVENESS_THRESHOLD)


def _format_replay_tool_result(
    replay: dict[str, Any],
    *,
    target_unresponsive: bool = False,
) -> str:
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
    if target_unresponsive:
        payload["target_unresponsive_warning"] = True
        payload["target_unresponsive_message"] = (
            "Multiple consecutive requests received no HTTP response (status_code=0). "
            "The target may be down or wedged from a DoS; avoid blind retries and check liveness."
        )
    return json.dumps(payload, ensure_ascii=False, default=str)


@function_tool(timeout=60)
@_proxy_health_advisory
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
    caido = await _ctx_caido(ctx)
    if caido is None:
        return _no_client()
    scope_id = clean_optional(scope_id)
    parent_id = clean_optional(parent_id)
    try:
        payload = await _call(
            caido,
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
@_proxy_health_advisory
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
    caido = await _ctx_caido(ctx)
    if caido is None:
        return _no_client()
    try:
        payload = await _call(
            caido,
            lambda client: caido_api.view_sitemap_entry_with_client(client, entry_id),
        )
        return json.dumps(payload, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001
        return _err("view_sitemap_entry", exc)


@function_tool(timeout=60)
@_proxy_health_advisory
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
    caido = await _ctx_caido(ctx)
    if caido is None:
        return _no_client()

    try:
        if action == "list":
            scopes = await _call(caido, caido_api.scope_list)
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
            scope = await _call(caido, lambda client: caido_api.scope_get(client, scope_id))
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
                caido,
                lambda client: caido_api.scope_create(
                    client, name=scope_name, allowlist=allowlist, denylist=denylist
                ),
                idempotent=False,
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
                caido,
                lambda client: caido_api.scope_update(
                    client, scope_id, name=scope_name, allowlist=allowlist, denylist=denylist
                ),
                idempotent=False,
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
        await _call(caido, lambda client: caido_api.scope_delete(client, scope_id), idempotent=False)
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


def _record_client_xss_primitives(
    dom_sinks: list[dict[str, Any]],
    pm_handlers: list[dict[str, Any]],
    source_surface: str,
) -> None:
    """Record critical DOM/CSPT sinks and vulnerable postMessage handlers onto the blackboard."""
    try:
        for ds in dom_sinks:
            sink_type = str(ds.get("sink_type") or "")
            sev = str(ds.get("severity") or "")
            if sink_type == "cspt_fetch_interpolation":
                add_primitive(
                    primitive_type="cspt_sink",
                    value=str(ds.get("snippet") or "")[:160],
                    source_surface=source_surface or "javascript_bundle",
                    description="Client-side fetch/axios path interpolation candidate for CSPT2XSS/CSRF.",
                )
            elif sev == "critical":
                add_primitive(
                    primitive_type="xss_sink",
                    value=str(ds.get("snippet") or "")[:160],
                    source_surface=source_surface or "javascript_bundle",
                    description=f"DOM XSS sink ({sink_type}) with source context {ds.get('sources_detected')}",
                )
        for pm in pm_handlers:
            if pm.get("severity") in ("critical", "high"):
                add_primitive(
                    primitive_type="xss_sink",
                    value=str(pm.get("snippet") or "")[:160],
                    source_surface=source_surface or "javascript_bundle",
                    description=str(pm.get("description") or "Vulnerable postMessage handler"),
                )
    except Exception:  # noqa: BLE001
        logger.debug("Failed to record client XSS primitive", exc_info=True)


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
    ("eval_execution", re.compile(r"""\b(?:eval|new\s+Function|Function)\s*\(([^;\n]{1,200})""")),
    ("document_write", re.compile(r"""\bdocument\.write(?:ln)?\s*\(([^;\n]{1,200})""")),
    ("inner_outer_html", re.compile(r"""\.(?:innerHTML|outerHTML)\s*=\s*([^;\n]{1,200})""")),
    (
        "insert_adjacent_html",
        re.compile(
            r"""\.(?:insertAdjacentHTML|setHTMLUnsafe|parseHTMLUnsafe|createContextualFragment|parseFromString)\s*\(([^;\n]{1,200})"""
        ),
    ),
    (
        "react_dangerously_set_html",
        re.compile(r"""dangerouslySetInnerHTML\s*:\s*\{([^}]{1,200})\}"""),
    ),
    (
        "vue_v_html",
        re.compile(r"""(?:\bv-html\s*=|domProps\s*:\s*\{\s*innerHTML\s*:)([^;\n}]{1,200})"""),
    ),
    (
        "angular_bypass_security",
        re.compile(
            r"""\bbypassSecurityTrust(?:Html|Script|Url|ResourceUrl)\s*\(([^;\n]{1,200})"""
        ),
    ),
    (
        "location_navigation",
        re.compile(
            r"""(?:(?:window|document)\.)?location(?:\.(?:href\s*=|(?:replace|assign)\s*\())([^;\n]{1,200})"""
        ),
    ),
    (
        "dom_script_or_iframe_sink",
        re.compile(r"""\.(?:srcdoc|src)\s*=\s*([^;\n]{1,200})"""),
    ),
    (
        "dynamic_module_import",
        re.compile(r"""\bimport\s*\(\s*([^)\n]{1,200})\)"""),
    ),
    (
        "cspt_fetch_interpolation",
        re.compile(
            r"""\b(?:fetch|axios(?:\.(?:get|post|put|delete|patch))?)\s*\(\s*(?:`[^`]*\$\{[^`]+`|[a-zA-Z0-9_$.]+\s*\+\s*[a-zA-Z0-9_$.]+)"""
        ),
    ),
    (
        "jquery_html",
        re.compile(r"""\$\([^)]+\)\.(?:html|append|prepend|after|before)\s*\(([^;\n]{1,200})"""),
    ),
)

_DOM_SOURCES = (
    "location.search",
    "location.hash",
    "location.href",
    "location.pathname",
    "document.referrer",
    "window.name",
    "document.cookie",
    "event.data",
    "e.data",
    "URLSearchParams",
    "useSearchParams",
    "useParams",
    "useRouter",
    "localStorage",
    "sessionStorage",
)

_STATIC_LITERAL_ONLY = re.compile(r"""^\s*(?:["'][^"']*["']|`[^$`]*`|null|undefined|""|'')\s*\)?\s*$""")


def _scan_dom_xss_sinks(content: str) -> list[dict[str, Any]]:
    """Detect client-side DOM execution sinks, framework sinks, CSPT fetches, and source flows."""
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()

    for sink_type, pattern in _DOM_XSS_SINKS:
        for match in pattern.finditer(content):
            snippet = match.group(0).strip()[:120]
            arg = match.group(1).strip() if match.lastindex and match.lastindex >= 1 else ""
            if sink_type in (
                "dom_script_or_iframe_sink",
                "dynamic_module_import",
                "location_navigation",
                "eval_execution",
                "inner_outer_html",
            ) and arg and _STATIC_LITERAL_ONLY.match(arg):
                continue
            if snippet in seen:
                continue
            seen.add(snippet)

            ctx_start = max(0, match.start() - 150)
            ctx_end = min(len(content), match.end() + 150)
            context_window = content[ctx_start:ctx_end]

            matched_sources = [src for src in _DOM_SOURCES if src in context_window]
            if matched_sources or sink_type in (
                "react_dangerously_set_html",
                "vue_v_html",
                "angular_bypass_security",
                "cspt_fetch_interpolation",
            ):
                severity = "critical" if (matched_sources or sink_type == "cspt_fetch_interpolation") else "high"
            else:
                severity = "medium"

            findings.append(
                {
                    "sink_type": sink_type,
                    "snippet": snippet,
                    "sources_detected": matched_sources,
                    "severity": severity,
                }
            )
            if len(findings) >= 100:
                break
        if len(findings) >= 100:
            break

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda item: severity_rank.get(str(item.get("severity", "medium")), 9))
    return findings[:40]


_POSTMESSAGE_INLINE_PATTERN = re.compile(
    r"""(?:window\.)?addEventListener\s*\(\s*["']message["']\s*,\s*(?:async\s+)?(?:function\s*(?:[a-zA-Z0-9_$]*)?\s*\(([^)]{0,120})\)|\(([^)]{0,120})\)\s*=>|([a-zA-Z0-9_$]+)\s*=>)\s*\{"""
)
_POSTMESSAGE_ONMESSAGE_PATTERN = re.compile(
    r"""(?:window\.)?onmessage\s*=\s*(?:async\s+)?(?:function\s*(?:[a-zA-Z0-9_$]*)?\s*\(([^)]{0,120})\)|\(?([^)=>{]{0,120})\)?\s*=>)\s*\{"""
)
_POSTMESSAGE_NAMED_PATTERN = re.compile(
    r"""(?:window\.)?addEventListener\s*\(\s*["']message["']\s*,\s*([a-zA-Z0-9_$.]+)\s*[,)]"""
)
_BROADCAST_CHANNEL_PATTERN = re.compile(r"""\bnew\s+BroadcastChannel\s*\(\s*["']([^"']+)["']\s*\)""")

_PM_SINKS = (
    "eval(",
    "Function(",
    ".innerHTML",
    ".outerHTML",
    "insertAdjacentHTML",
    "dangerouslySetInnerHTML",
    "location.href",
    "location.replace",
    "location.assign",
    "document.write",
    ".srcdoc",
    "fetch(",
)


def _extract_balanced_brace_body(content: str, open_brace_idx: int, max_len: int = 1500) -> str:
    """Extract JS block content starting after '{' using balanced brace depth."""
    depth = 1
    end_limit = min(len(content), open_brace_idx + 1 + max_len)
    idx = open_brace_idx + 1
    in_quote: str | None = None
    while idx < end_limit and depth > 0:
        ch = content[idx]
        if in_quote:
            if ch == "\\" and idx + 1 < end_limit:
                idx += 2
                continue
            if ch == in_quote:
                in_quote = None
        elif ch in ('"', "'", "`"):
            in_quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return content[open_brace_idx + 1 : idx]
        idx += 1
    return content[open_brace_idx + 1 : end_limit]


def _analyze_pm_handler_body(
    raw_params: str, body: str, preview: str, seen: set[str], handlers: list[dict[str, Any]]
) -> None:
    if preview in seen:
        return
    seen.add(preview)

    destructured_origin = bool(re.search(r"\{[^}]*\borigin\b[^}]*\}", raw_params))
    param_name = (
        re.sub(r"[^a-zA-Z0-9_$]", "", raw_params.split(",", maxsplit=1)[0].strip())
        if not destructured_origin
        else ""
    )
    if not param_name and not destructured_origin:
        param_name = "e"

    origin_tokens = [tok for tok in (f"{param_name}.origin" if param_name else "", "origin" if destructured_origin else "") if tok]
    if origin_tokens:
        origin_regex_alt = "|".join(re.escape(tok) for tok in origin_tokens)
    else:
        origin_regex_alt = r"[a-zA-Z0-9_$]+\.origin"

    has_origin_check = bool(
        re.search(
            rf"(?:{origin_regex_alt})\s*(?:===|!==|==|!=|\.\s*(?:indexOf|includes|endsWith|startsWith|match)\s*\()|\.test\s*\(\s*(?:{origin_regex_alt})\b",
            body,
        )
    )
    loose_regex_check = bool(
        re.search(
            rf"(?:{origin_regex_alt})\s*\.\s*(?:indexOf|includes|endsWith|startsWith|match)\s*\(|(?:\.test\s*\(\s*(?:{origin_regex_alt})\b)",
            body,
        )
    )
    has_sink = any(sink in body for sink in _PM_SINKS)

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
                "severity": "critical" if has_sink else "high",
                "snippet": preview,
                "has_execution_sink": has_sink,
                "description": (
                    "postMessage handler uses weak origin check "
                    "(.indexOf/.includes/.endsWith/.startsWith/regex) susceptible to spoofing."
                ),
            }
        )


def _scan_postmessage_handlers(content: str) -> list[dict[str, Any]]:
    """Analyze inline, async, destructured, named postMessage & BroadcastChannel listeners."""
    handlers: list[dict[str, Any]] = []
    seen: set[str] = set()

    for pattern in (_POSTMESSAGE_INLINE_PATTERN, _POSTMESSAGE_ONMESSAGE_PATTERN):
        for match in pattern.finditer(content):
            raw_params = next((g for g in match.groups() if g is not None), "e").strip()
            open_brace_idx = match.end() - 1
            body = _extract_balanced_brace_body(content, open_brace_idx)
            preview = (content[match.start() : min(len(content), match.start() + 140)]).strip()
            _analyze_pm_handler_body(raw_params, body, preview, seen, handlers)
            if len(handlers) >= 30:
                break

    for match in _POSTMESSAGE_NAMED_PATTERN.finditer(content):
        fn_ref = match.group(1).strip()
        if fn_ref in ("function", "async"):
            continue
        preview = match.group(0).strip()[:140]
        if preview in seen:
            continue
        seen.add(preview)
        handlers.append(
            {
                "issue": "named_postmessage_listener",
                "severity": "medium",
                "snippet": preview,
                "has_execution_sink": False,
                "description": (
                    f"Named postMessage callback '{fn_ref}' detected; inspect with metis-dom-tracer "
                    "to resolve its runtime definition and origin checks."
                ),
            }
        )
        if len(handlers) >= 30:
            break

    for match in _BROADCAST_CHANNEL_PATTERN.finditer(content):
        channel_name = match.group(1).strip()
        preview = match.group(0).strip()[:140]
        if preview in seen:
            continue
        seen.add(preview)
        handlers.append(
            {
                "issue": "broadcast_channel_surface",
                "severity": "medium",
                "snippet": preview,
                "has_execution_sink": False,
                "description": (
                    f"BroadcastChannel('{channel_name}') cross-tab messaging bus detected; check same-origin "
                    "HTML/widget gadgets that can inject messages into this channel."
                ),
            }
        )
        if len(handlers) >= 30:
            break

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    handlers.sort(key=lambda item: severity_rank.get(str(item.get("severity", "medium")), 9))
    return handlers[:25]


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
            "replay_across_principals and custom authorization scripts (hybrid container swap & nested FK injection)."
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
            "Run custom authentication scripts (state fixation, redirect_uri, scope escalation, "
            "JWT claims, and password reset flows)."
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
            "Run send_race_burst and custom business logic scripts on coupon/redemption/transfer "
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
            "Run configure_callback_endpoint and custom scripts for second-order SSRF, "
            "PDF/renderer RCE, and Blind XSS."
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
                    "Run seed_principal_workflow_traffic -> replay_across_principals (write-path "
                    "POST/PUT/PATCH/DELETE + read BOLA) and custom mass assignment scripts."
                ),
            }
        )

    sinks = list(dom_sinks or [])
    handlers = list(pm_handlers or [])
    if sinks or handlers:
        critical_sinks = sum(1 for x in sinks if x.get("severity") == "critical")
        high_or_crit_pm = sum(
            1 for x in handlers if x.get("severity") in ("critical", "high")
        )
        priority_score = (
            (critical_sinks * 8)
            + ((len(sinks) - critical_sinks) * 4)
            + (high_or_crit_pm * 8)
            + ((len(handlers) - high_or_crit_pm) * 4)
        )
        clusters.append(
            {
                "workflow_cluster": "client_dom_cspt_postmessage_workflow",
                "priority_score": priority_score,
                "endpoint_count": len(sinks) + len(handlers),
                "mutation_candidate_count": len(handlers) + critical_sinks,
                "sample_endpoints": [
                    str(x.get("sink_type") or x.get("sink") or x.get("issue") or "dom_sink")
                    for x in (*sinks[:5], *handlers[:5])
                ],
                "graphql_operations": [],
                "recommended_solver_mission": (
                    "Run pre-navigation CDP tracing (`metis-dom-tracer <url> --canary metis7x`) "
                    "and custom scripts for DOM sink, CSPT2XSS, rich-text/mXSS, and postMessage Proxy auditing."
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
@_proxy_health_advisory
async def extract_endpoints_from_js(
    ctx: RunContextWrapper,
    request_id: str | None = None,
    js_content: str | None = None,
    script_url: str | None = None,
    url: str | None = None,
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
        script_url: Optional remote URL of the JavaScript file to fetch and analyze.
        url: Alias for script_url.
        base_url: Optional base URL (e.g. "https://target.com") used to resolve
            relative paths to full URLs.
    """
    try:
        content = js_content
        remote_url = (script_url or url or "").strip()
        if not content and remote_url:
            from metis.tools.proxy.source_maps import _fetch_remote_content  # noqa: PLC0415
            caido = await _ctx_caido(ctx)
            content, _ = await _fetch_remote_content(caido, remote_url)
            if not base_url:
                base_url = remote_url

        if not content and request_id:
            caido = await _ctx_caido(ctx)
            if caido is None:
                return _no_client()
            result = await _call(
                caido,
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
                _fetch_remote_content,
                _persist_unpacked_sources_to_workspace,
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
                    raw_map, _map_headers = await _fetch_remote_content(caido_client, map_url)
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
                    _persist_unpacked_sources_to_workspace(map_url, sources, sources_content)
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
@_proxy_health_advisory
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
    caido = await _ctx_caido(ctx)
    if caido is None:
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
                    if len(all_dom_sinks) < 120 and not any(
                        x.get("snippet") == ds.get("snippet") for x in all_dom_sinks
                    ):
                        all_dom_sinks.append(ds)
                for pm in pm_handlers:
                    if len(all_pm_handlers) < 80 and not any(
                        x.get("snippet") == pm.get("snippet") for x in all_pm_handlers
                    ):
                        all_pm_handlers.append(pm)

        # Proactively fetch unvisited high-value chunks from Next.js build manifests
        fetched_chunks_count = 0
        for chunk_url in list(all_unvisited_chunks)[:10]:
            if not chunk_url.startswith(("http://", "https://")):
                continue
            try:
                from metis.tools.proxy.source_maps import _fetch_remote_content  # noqa: PLC0415

                chunk_body, _chunk_headers = await _fetch_remote_content(caido_client, chunk_url)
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
                    for ds in _scan_dom_xss_sinks(chunk_body):
                        if len(all_dom_sinks) < 120 and not any(
                            x.get("snippet") == ds.get("snippet") for x in all_dom_sinks
                        ):
                            all_dom_sinks.append(ds)
                    for pm in _scan_postmessage_handlers(chunk_body):
                        if len(all_pm_handlers) < 80 and not any(
                            x.get("snippet") == pm.get("snippet") for x in all_pm_handlers
                        ):
                            all_pm_handlers.append(pm)
            except Exception:  # noqa: BLE001
                logger.debug("Proactive chunk fetch note for %s", chunk_url, exc_info=True)

        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        all_dom_sinks.sort(key=lambda x: sev_order.get(str(x.get("severity", "medium")), 9))
        all_pm_handlers.sort(key=lambda x: sev_order.get(str(x.get("severity", "medium")), 9))
        all_dom_sinks = all_dom_sinks[:40]
        all_pm_handlers = all_pm_handlers[:25]
        _record_client_xss_primitives(
            all_dom_sinks, all_pm_handlers, inferred_base or "javascript_bundle"
        )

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
                "to 'seed_principal_workflow_traffic' and custom authorization auditing scripts for BOLA/IDOR auditing."
            ),
        }

    try:
        res = await _call(caido, _do_discover)
    except Exception as exc:  # noqa: BLE001
        return _err("discover_api_surface", exc)

    return json.dumps(res, ensure_ascii=False, default=str)

