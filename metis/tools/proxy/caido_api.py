"""Shared Caido proxy helpers and sandbox-importable ``caido_api`` module."""

from __future__ import annotations

import asyncio
import contextlib
import difflib
import json
import logging
import os
import re
import secrets
import threading
import time
import urllib.request
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import parse_qs, unquote, urlencode, urlparse, urlunparse


# The generated Caido GraphQL schema module is slow to import and is only needed
# once a proxy tool actually runs, so the SDK is imported on first use rather
# than at module scope, which would put it on every launch's critical path.
if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from caido_sdk_client import Client
    from caido_sdk_client import Client as CaidoClient
    from caido_sdk_client.types import ConnectionInfoInput


RequestPart = Literal["request", "response"]

logger = logging.getLogger(__name__)

SortBy = Literal[
    "timestamp",
    "host",
    "method",
    "path",
    "status_code",
    "response_time",
    "response_size",
    "source",
]
SortOrder = Literal["asc", "desc"]
ScopeAction = Literal["get", "list", "create", "update", "delete"]
SitemapDepth = Literal["DIRECT", "ALL"]
_SITEMAP_PAGE_SIZE = 30

_DEFAULT_CAIDO_URL = "http://127.0.0.1:48080"
_CLIENT_CACHE: dict[str, Client] = {}
_CLIENT_LOCK = asyncio.Lock()
_REQ_FIELD_MAP: dict[SortBy, tuple[str, str]] = {
    "timestamp": ("req", "created_at"),
    "host": ("req", "host"),
    "method": ("req", "method"),
    "path": ("req", "path"),
    "source": ("req", "source"),
    "status_code": ("resp", "code"),
    "response_time": ("resp", "roundtrip"),
    "response_size": ("resp", "length"),
}


_ORIGIN_IP_REGISTRY: dict[str, str] = {}
_ORIGIN_IP_LOCK = threading.Lock()

_ORIGIN_CLEARANCE_REGISTRY: dict[str, dict[str, str]] = {}
_ORIGIN_CLEARANCE_LOCK = threading.Lock()


def set_target_origin_ip(hostname: str, origin_ip: str) -> None:
    """Register or update an origin IP mapping for a target hostname."""
    key = hostname.strip().lower()
    if not key or not origin_ip:
        return
    with _ORIGIN_IP_LOCK:
        _ORIGIN_IP_REGISTRY[key] = origin_ip.strip()


def get_target_origin_ip(hostname: str) -> str | None:
    """Retrieve the registered origin IP for a target hostname if any."""
    key = hostname.strip().lower()
    if not key:
        return None
    with _ORIGIN_IP_LOCK:
        if key in _ORIGIN_IP_REGISTRY:
            return _ORIGIN_IP_REGISTRY[key]
        for registered_host, ip in _ORIGIN_IP_REGISTRY.items():
            if key == registered_host or key.endswith(f".{registered_host}"):
                return ip
    return None


def clear_origin_ip_registry() -> None:
    """Clear all origin IP mappings."""
    with _ORIGIN_IP_LOCK:
        _ORIGIN_IP_REGISTRY.clear()


def register_origin_clearance_cookies(hostname: str, cookies: dict[str, str]) -> None:
    """Store clearance/telemetry cookies for a target hostname."""
    key = hostname.strip().lower()
    if not key or not cookies:
        return
    telemetry_keys = (
        "_abck", "bm_sz", "bm_sv", "ak_bmsc", "cf_clearance", "__cf_bm",
        "datadome", "kp_uidz", "_px3", "_pxde", "_pxvid", "_pxhd", "aws-waf-token"
    )
    filtered = {
        k: v
        for k, v in cookies.items()
        if k.lower() in telemetry_keys or k.lower().startswith(("cf_", "bm_", "x-kpsdk-", "_px"))
    }
    if not filtered:
        filtered = dict(cookies)
    with _ORIGIN_CLEARANCE_LOCK:
        if key not in _ORIGIN_CLEARANCE_REGISTRY:
            _ORIGIN_CLEARANCE_REGISTRY[key] = {}
        _ORIGIN_CLEARANCE_REGISTRY[key].update(filtered)


def get_origin_clearance_cookies(hostname: str) -> dict[str, str]:
    """Retrieve telemetry/clearance cookies for a target hostname."""
    key = hostname.strip().lower()
    if not key:
        return {}
    with _ORIGIN_CLEARANCE_LOCK:
        if key in _ORIGIN_CLEARANCE_REGISTRY:
            return dict(_ORIGIN_CLEARANCE_REGISTRY[key])
        for registered_host, cookies in _ORIGIN_CLEARANCE_REGISTRY.items():
            if key == registered_host or key.endswith(f".{registered_host}"):
                return dict(cookies)
    return {}


def clear_origin_clearance_registry() -> None:
    """Clear registered clearance cookies."""
    with _ORIGIN_CLEARANCE_LOCK:
        _ORIGIN_CLEARANCE_REGISTRY.clear()


def caido_url() -> str:
    return os.environ.get("METIS_CAIDO_URL", _DEFAULT_CAIDO_URL).rstrip("/")


def _graphql_url() -> str:
    base_url = caido_url()
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid Caido URL: {base_url}")
    return f"{base_url}/graphql"


def _login_as_guest() -> str:
    body = json.dumps({"query": "mutation { loginAsGuest { token { accessToken } } }"}).encode(
        "utf-8"
    )
    req = urllib.request.Request(  # noqa: S310
        _graphql_url(),
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310  # nosec B310
        payload = json.loads(resp.read())
    return str(payload["data"]["loginAsGuest"]["token"]["accessToken"])


async def _new_client() -> Client:
    from caido_sdk_client import Client, TokenAuthOptions

    token = await asyncio.to_thread(_login_as_guest)
    client = Client(caido_url(), auth=TokenAuthOptions(token=token))
    await client.connect()
    return client


async def get_client() -> Client:
    """Return the shared Caido client, creating it under a lock if needed.

    The lock prevents two concurrent callers from each building a client and
    racing ``connect()`` on the same transport ("Transport is already
    connected").
    """
    async with _CLIENT_LOCK:
        client = _CLIENT_CACHE.get("default")
        if client is None:
            client = await _new_client()
            _CLIENT_CACHE["default"] = client
        return client


_RESTARTABLE_MARKERS: tuple[str, ...] = (
    "connector is closed",
    "server disconnected",
    "connection refused",
    "connection reset",
    "connection closed",
    "session is closed",
    "transport is already connected",
    "cannot connect to host",
)


def is_restartable_transport_error(exc: BaseException) -> bool:
    """Classify whether ``exc`` looks like the Caido transport died.

    The SDK re-raises gql/aiohttp transport failures (connection refused,
    server disconnected, ...) as ``NetworkUserError``. Everything else is
    matched by walking the exception chain for connection-shaped names and
    messages, which keeps this helper free of SDK imports (this module is
    copied standalone into the sandbox image, and the SDK is slow to import).

    Shared with the host-side ``SharedCaidoClient`` reconnect logic.
    """
    if type(exc).__name__ == "NetworkUserError":
        return True
    seen: set[int] = set()
    stack: list[BaseException] = [exc]
    while stack:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        text = f"{type(current).__name__}: {current}".lower()
        if any(marker in text for marker in _RESTARTABLE_MARKERS):
            return True
        for attr in ("source", "__cause__", "__context__"):
            inner = getattr(current, attr, None)
            if isinstance(inner, BaseException):
                stack.append(inner)
    return False


async def _drop_dead_client() -> None:
    """Remove the cached client from the cache, closing it best-effort."""
    cached = _CLIENT_CACHE.pop("default", None)
    if cached is not None:
        with contextlib.suppress(Exception):
            await cached.aclose()


async def call_with_client[T](
    fn: Callable[[Client], Awaitable[T]],
    *,
    idempotent: bool = True,
) -> T:
    """Run ``fn`` against the shared client, serialized through ``_CLIENT_LOCK``.

    The Caido GraphQL transport is not safe for concurrent use: two in-flight
    requests race and raise "Transport is already connected". Serializing every
    proxy call through the lock prevents that.

    When a call fails with a transport-shaped error (the caido-cli sidecar
    crashed or was restarted by its in-container supervisor), the dead client
    is dropped and rebuilt. Idempotent (read) calls are retried once on the
    fresh client; mutations heal the cache but re-raise so a side effect is
    never applied twice.
    """
    async with _CLIENT_LOCK:
        client = _CLIENT_CACHE.get("default")
        try:
            if client is None:
                client = await _new_client()
                _CLIENT_CACHE["default"] = client
            return await fn(client)
        except Exception as exc:
            if not is_restartable_transport_error(exc):
                raise
            logger.warning("Caido transport failure (%s); rebuilding the shared client", exc)
            await _drop_dead_client()
            if not idempotent:
                raise
        client = await _new_client()
        _CLIENT_CACHE["default"] = client
        return await fn(client)


async def close_client() -> None:
    async with _CLIENT_LOCK:
        client = _CLIENT_CACHE.pop("default", None)
    if client is None:
        return
    await client.aclose()


async def list_requests_with_client(
    client: CaidoClient,
    *,
    httpql_filter: str | None = None,
    first: int = 50,
    after: str | None = None,
    sort_by: SortBy = "timestamp",
    sort_order: SortOrder = "desc",
    scope_id: str | None = None,
) -> Any:
    builder = client.request.list().first(first)
    if httpql_filter:
        builder = builder.filter(httpql_filter)
    if after:
        builder = builder.after(after)
    if scope_id:
        builder = builder.scope(scope_id)
    target, field = _REQ_FIELD_MAP[sort_by]
    builder = (builder.descending if sort_order == "desc" else builder.ascending)(target, field)
    return await builder.execute()


async def get_request_with_client(
    client: CaidoClient,
    request_id: str,
    *,
    part: RequestPart = "request",
) -> Any:
    # The Caido SDK's generated pydantic model marks Request.raw and
    # Response.raw as required strings even though the GraphQL fragment
    # makes them conditional via `@include(if: $includeRequestRaw)`.
    # Passing False for either causes pydantic validation to fail with
    # "Field required" on the missing raw field. Always request both —
    # the caller picks which one to surface via ``part``.
    from caido_sdk_client.types import RequestGetOptions

    opts = RequestGetOptions(request_raw=True, response_raw=True)
    return await client.request.get(request_id, opts)


_FRAMING_HEADERS = frozenset({"content-length", "transfer-encoding"})


def build_raw_request(
    *,
    method: str,
    url: str,
    headers: dict[str, str],
    body: str,
    preserve_framing: bool = False,
    raw_headers: list[list[str]] | list[tuple[str, str]] | None = None,
    origin_ip: str | None = None,
) -> tuple[ConnectionInfoInput, bytes]:
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"Invalid URL: {url}")
    is_tls = parsed.scheme.lower() == "https"
    host = parsed.hostname or ""
    port = parsed.port or (443 if is_tls else 80)
    path = parsed.path or "/"
    if parsed.params:
        path = f"{path};{parsed.params}"
    elif url.endswith(";") and not path.endswith(";"):
        path = f"{path};"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    final_headers = {**headers}
    final_headers.setdefault("Host", parsed.netloc)
    final_headers.setdefault(
        "User-Agent",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    )
    # Framing headers inherited from the captured request describe the ORIGINAL
    # body; once the body is modified for replay they are stale. By default we send a
    # plain (non-chunked) body with an explicit Content-Length, so drop any
    # inherited Content-Length AND Transfer-Encoding (case-insensitively) and
    # recompute the length from the body actually being sent. When testing HTTP
    # Request Smuggling (CL.TE, TE.CL, TE.TE), callers set preserve_framing=True
    # so custom Content-Length / Transfer-Encoding headers are sent verbatim.
    if not preserve_framing:
        final_headers = {
            k: v for k, v in final_headers.items() if k.lower() not in _FRAMING_HEADERS
        }
        if body:
            final_headers["Content-Length"] = str(len(body.encode("utf-8")))

    dest_ip = origin_ip or get_target_origin_ip(host)
    conn_host = dest_ip if dest_ip else host
    sni_val = host if (dest_ip and is_tls) else None

    from caido_sdk_client.types import ConnectionInfoInput

    lines = [f"{method.upper()} {path} HTTP/1.1"]
    lines.extend(f"{k}: {v}" for k, v in final_headers.items())
    lines.extend(
        f"{pair[0]}: {pair[1]}"
        for pair in raw_headers or ()
        if isinstance(pair, list | tuple) and len(pair) == 2
    )
    raw = ("\r\n".join(lines) + "\r\n\r\n" + body).encode("utf-8")
    return ConnectionInfoInput(host=conn_host, port=port, is_tls=is_tls, sni=sni_val), raw


_RESPONSE_BODY_MAX_CHARS = 524_288  # 512 KB to retain full JS bundles, schemas, and API responses


def _parse_response_headers(lines: list[str]) -> tuple[dict[str, str], list[str]]:
    headers: dict[str, str] = {}
    set_cookies: list[str] = []
    for line in lines:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k_clean = k.strip()
        v_clean = v.strip()
        if k_clean.lower() == "set-cookie":
            set_cookies.append(v_clean)
            prev = headers.get(k_clean)
            headers[k_clean] = f"{prev}; {v_clean}" if prev else v_clean
        else:
            headers[k_clean] = v_clean
    return headers, set_cookies


def parse_raw_response(
    raw_bytes: bytes | None,
    *,
    max_chars: int | None = None,
) -> dict[str, Any] | None:
    """Parse a raw HTTP response into the same shape ``list_requests`` emits.

    Returns ``None`` when ``raw_bytes`` is missing or unparseable. On
    success returns ``{status_code, length, headers, set_cookies, body, body_truncated}``
    where ``body`` is decoded as UTF-8 (replacement chars on invalid
    bytes) and clipped at ``max_chars`` (defaults to :data:`_RESPONSE_BODY_MAX_CHARS`).
    """
    if not raw_bytes:
        return None
    limit = (
        None
        if (max_chars is not None and max_chars <= 0)
        else (_RESPONSE_BODY_MAX_CHARS if max_chars is None else max_chars)
    )
    try:
        head, _, body_bytes = raw_bytes.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
        if not lines:
            return None
        status_parts = lines[0].split(" ", 2)
        if len(status_parts) < 2 or not status_parts[1].isdigit():
            return None
        status_code = int(status_parts[1])
        headers, set_cookies = _parse_response_headers(lines[1:])
        body_text = body_bytes.decode("utf-8", errors="replace")
        if limit is not None and len(body_text) > limit:
            body_truncated = True
            body_text = body_text[:limit]
        else:
            body_truncated = False
        parsed: dict[str, Any] = {
            "status_code": status_code,
            "length": len(body_bytes),
            "headers": headers,
            "body": body_text,
            "body_truncated": body_truncated,
        }
        if set_cookies:
            parsed["set_cookies"] = set_cookies
    except Exception:  # noqa: BLE001 - tolerate any malformed raw bytes; None signals "unparseable" to the caller.
        return None
    else:
        return parsed


def parse_raw_request(raw_content: str) -> dict[str, Any]:
    if "\r\n\r\n" in raw_content:
        head_block, _, body = raw_content.partition("\r\n\r\n")
        head_lines = head_block.split("\r\n")
    elif "\n\n" in raw_content:
        head_block, _, body = raw_content.partition("\n\n")
        head_lines = head_block.split("\n")
    else:
        head_lines = raw_content.splitlines()
        body = ""

    if not head_lines:
        raise ValueError("Invalid request line format")
    request_line = head_lines[0].strip().split(" ")
    if len(request_line) < 2:
        raise ValueError("Invalid request line format")
    method, url_path = request_line[0], request_line[1]

    parsed_headers: dict[str, str] = {}
    for line in head_lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            parsed_headers[key.strip()] = value.strip()

    return {"method": method, "url_path": url_path, "headers": parsed_headers, "body": body}


def full_url_from_components(
    original: Any,
    components: dict[str, Any],
    modifications: dict[str, Any],
) -> str:
    if "url" in modifications:
        return str(modifications["url"])
    headers = components["headers"]
    host_header = headers.get("Host") or original.host
    scheme = "https" if original.is_tls else "http"
    return f"{scheme}://{host_header}{components['url_path']}"


_PATH_TOKEN_RE = re.compile(r"([^\.\[\]]+)|\[(\d+)\]")


def set_nested_json_value(root: dict[str, Any], path_expr: str, value: Any) -> None:
    """Mutate a nested dictionary/list in-place using dot/bracket path notation (e.g. ``a.b[0].c``)."""
    if path_expr in root or ("." not in path_expr and "[" not in path_expr):
        root[path_expr] = value
        return

    tokens: list[str | int] = []
    for match in _PATH_TOKEN_RE.finditer(path_expr):
        key_tok, idx_tok = match.groups()
        if idx_tok is not None:
            tokens.append(int(idx_tok))
        elif key_tok is not None:
            tokens.append(key_tok)

    if not tokens:
        root[path_expr] = value
        return

    curr: Any = root
    for i, tok in enumerate(tokens[:-1]):
        next_tok = tokens[i + 1]
        if isinstance(tok, str):
            if not isinstance(curr, dict):
                return
            if tok not in curr or not isinstance(curr[tok], dict | list):
                curr[tok] = [] if isinstance(next_tok, int) else {}
            curr = curr[tok]
        elif isinstance(tok, int):
            if not isinstance(curr, list) or tok >= len(curr):
                return
            curr = curr[tok]

    last_tok = tokens[-1]
    if (isinstance(last_tok, str) and isinstance(curr, dict)) or (
        isinstance(last_tok, int) and isinstance(curr, list) and last_tok < len(curr)
    ):
        curr[last_tok] = value


def extract_json_leaf_paths(obj: Any, prefix: str = "", max_depth: int = 6) -> list[str]:
    """Return dot/bracket paths for all scalar leaf nodes in a JSON structure."""
    paths: list[str] = []
    if max_depth <= 0:
        return paths
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "query" and prefix == "" and "variables" in obj:
                # Skip raw GraphQL query document string when variables dict is present
                continue
            cur = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict | list):
                paths.extend(extract_json_leaf_paths(v, cur, max_depth - 1))
            elif isinstance(v, str | int | float) and not isinstance(v, bool):
                paths.append(cur)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:5]):
            cur = f"{prefix}[{idx}]"
            if isinstance(item, dict | list):
                paths.extend(extract_json_leaf_paths(item, cur, max_depth - 1))
            elif isinstance(item, str | int | float) and not isinstance(item, bool):
                paths.append(cur)
    return paths


def _transmute_request_zone(
    method: str,
    final_url: str,
    headers: dict[str, str],
    body: str,
    transmute_type: str,
    charset: str | None = None,
    extra_params: dict[str, Any] | None = None,
) -> tuple[str, str, dict[str, str], str]:
    """Convert request parameters between ARGS (query string), JSON, and Multipart Form Data."""
    parsed = urlparse(final_url)
    all_params: dict[str, Any] = {
        k: v if len(v) > 1 else (v[0] if v else "")
        for k, v in parse_qs(parsed.query, keep_blank_values=True).items()
    }
    if extra_params:
        all_params.update(extra_params)
    clean_url = urlunparse(parsed._replace(query=""))

    new_method = "POST" if method == "GET" else method
    new_headers = dict(headers)
    new_body = body

    if transmute_type == "json":
        json_payload: dict[str, Any] = {}
        if new_body:
            try:
                existing = json.loads(new_body)
                if isinstance(existing, dict):
                    json_payload = existing
            except (json.JSONDecodeError, TypeError, ValueError):
                pass
        for pk, pv in all_params.items():
            set_nested_json_value(json_payload, str(pk), pv)
        new_body = json.dumps(json_payload)
        ct = f"application/json; charset={charset}" if charset else "application/json"
        new_headers["Content-Type"] = ct

    elif transmute_type == "multipart":
        boundary = f"----MetisFormBoundary{secrets.token_hex(8)}"
        parts: list[str] = []
        for k, v in all_params.items():
            parts.append(
                f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
            )
        parts.append(f"--{boundary}--\r\n")
        new_body = "".join(parts)
        new_headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"

    elif transmute_type == "form":
        new_body = urlencode(all_params, doseq=True)
        ct = (
            f"application/x-www-form-urlencoded; charset={charset}"
            if charset
            else "application/x-www-form-urlencoded"
        )
        new_headers["Content-Type"] = ct

    return new_method, clean_url, new_headers, new_body


def apply_modifications(
    components: dict[str, Any],
    modifications: dict[str, Any],
    full_url: str,
) -> dict[str, Any]:
    method = str(modifications.get("method") or components["method"]).upper()
    headers = dict(components["headers"])
    body = components["body"]
    final_url = full_url

    transmute = modifications.get("transmute_zone")
    if transmute in ("json", "multipart", "form"):
        method, final_url, headers, body = _transmute_request_zone(
            method=method,
            final_url=final_url,
            headers=headers,
            body=body,
            transmute_type=transmute,
            charset=modifications.get("charset"),
            extra_params=modifications.get("params"),
        )
    elif "params" in modifications:
        parsed = urlparse(final_url)
        existing: dict[str, Any] = {
            k: v if len(v) > 1 else (v[0] if v else "")
            for k, v in parse_qs(parsed.query, keep_blank_values=True).items()
        }
        existing.update(modifications["params"])
        final_url = urlunparse(parsed._replace(query=urlencode(existing, doseq=True)))

    if "headers" in modifications:
        headers.update(modifications["headers"])
    if "body" in modifications:
        body = modifications["body"]
    if "cookies" in modifications:
        cookies: dict[str, str] = {}
        if headers.get("Cookie"):
            for cookie in headers["Cookie"].split(";"):
                if "=" in cookie:
                    k, v = cookie.split("=", 1)
                    cookies[k.strip()] = v.strip()
        cookies.update(modifications["cookies"])
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())

    return {
        "method": method,
        "url": final_url,
        "headers": headers,
        "body": body,
        "preserve_framing": bool(modifications.get("preserve_framing", False)),
        "raw_headers": modifications.get("raw_headers"),
    }


def detect_waf_block(
    status_code: int,
    headers: dict[str, Any] | None = None,
    body: str | None = None,
) -> dict[str, Any] | None:
    """Classify whether an HTTP response was blocked by a WAF or bot defense product."""
    if status_code not in (403, 406, 429, 503):
        return None
    headers_lower = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    body_str = (body or "")[:8192].lower()

    waf_name = None
    waf_reason = None
    evasion_advice = None

    # Cloudflare
    cf_mitigated = headers_lower.get("cf-mitigated", "")
    if (
        "cf-ray" in headers_lower
        or "cloudflare" in headers_lower.get("server", "")
        or cf_mitigated == "challenge"
        or "cf-chl-bypass" in headers_lower
    ):
        cf_patterns = (
            "attention required! | cloudflare",
            "error code: 1020",
            "cf-browser-verification",
            "challenge-platform",
            "cloudflare ray id",
            "just a moment...",
            "turnstile",
            "enable javascript and cookies to continue",
        )
        if any(sig in body_str for sig in cf_patterns) or cf_mitigated == "challenge":
            waf_name = "Cloudflare WAF / Bot Management"
            waf_reason = (
                "Cloudflare Turnstile or managed challenge triggered (cf-mitigated: challenge)."
                if cf_mitigated == "challenge"
                else "Cloudflare challenge or security block triggered."
            )
            evasion_advice = (
                "Cloudflare edge block detected. 1) Call discover_origin_ip to find backend IP, "
                "2) Call harvest_browser_telemetry_cookies to solve cf_clearance challenge, "
                "3) If Turnstile is present call wait_for_user, "
                "4) Use repeat_request(transmute_zone='multipart') or "
                "custom evasion mutations in your test scripts."
            )
    # AWS WAF
    if not waf_name and (
        "x-amzn-errortype" in headers_lower
        or "aws-waf-token" in headers_lower.get("set-cookie", "")
        or ("request blocked" in body_str and "aws waf" in body_str)
    ):
        waf_name = "AWS WAF"
        waf_reason = "AWS WAF WebACL rule blocked request body or headers."
        evasion_advice = (
            "Test chunked encoding, parameter pollution, case variation, or alternate encodings."
        )
    # Akamai
    if (
        not waf_name
        and (
            "akamai" in headers_lower.get("server", "")
            or "x-akamai-transformed" in headers_lower
            or "reference&#32;&#35;" in body_str
            or "reference #" in body_str
            or "ak_bmsc" in headers_lower.get("set-cookie", "")
            or "_abck" in headers_lower.get("set-cookie", "")
        )
        and ("access denied" in body_str or status_code == 403 or "challenge" in body_str)
    ):
        waf_name = "Akamai App & API Protector / Kona"
        waf_reason = "Akamai Kona / Web Application Protector denied access with reference ID."
        evasion_advice = (
            "Akamai edge block detected. 1) Call discover_origin_ip to find backend IP, "
            "2) Call harvest_browser_telemetry_cookies to solve _abck sensor token, "
            "3) If CAPTCHA is present call wait_for_user, "
            "4) Use repeat_request(transmute_zone='multipart') or "
            "custom evasion mutations in your test scripts."
        )
    # Imperva / Incapsula
    if not waf_name and (
        "x-iinfo" in headers_lower
        or "incapsula" in headers_lower.get("x-cdn", "")
        or "visid_incap" in headers_lower.get("set-cookie", "")
        or "incapsula incident id" in body_str
    ):
        waf_name = "Imperva / Incapsula"
        waf_reason = "Imperva rule triggered with incident code."
        evasion_advice = (
            "Inspect blocked keywords, test payload chunking or unicode escape variations."
        )
    # DataDome
    if not waf_name and (
        "x-datadome" in headers_lower
        or "datadome" in headers_lower.get("set-cookie", "")
        or "datadome" in body_str
        or "captcha-delivery.com" in body_str
        or "geo.captcha-delivery.com" in body_str
    ):
        waf_name = "DataDome Bot Protection"
        waf_reason = "DataDome classified request as automated bot activity."
        evasion_advice = "Coordinate headless browser emulation or slow request rate."
    # F5 ASM
    if not waf_name and (
        "the requested url was rejected. please consult with your administrator" in body_str
    ):
        waf_name = "F5 BIG-IP ASM"
        waf_reason = "F5 BIG-IP Application Security Manager block page."
        evasion_advice = "Inspect support ID, avoid null bytes, test parameter tampering."

    if waf_name:
        actions = []
        if "Akamai" in waf_name or "Cloudflare" in waf_name or "DataDome" in waf_name:
            actions = [
                "discover_origin_ip",
                "harvest_browser_telemetry_cookies",
                "custom_script_evasion",
            ]
        elif "AWS" in waf_name or "Imperva" in waf_name or "F5" in waf_name:
            actions = [
                "custom_script_evasion",
                "repeat_request(transmute_zone='multipart')",
            ]
        return {
            "blocked_by_waf": True,
            "waf_provider": waf_name,
            "reason": waf_reason,
            "evasion_advisory": evasion_advice,
            "recommended_actions": actions,
        }
    return None


_DATABASE_ERROR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PostgreSQL",
        re.compile(
            r"""(?:psycopg2\.errors\.|PG::SyntaxError|syntax error at or near\s+['"]|"""
            r"""PostgreSQL query failed|unterminated quoted string at or near|"""
            r"""current transaction is aborted|operator does not exist:)""",
            re.IGNORECASE,
        ),
    ),
    (
        "MySQL/MariaDB",
        re.compile(
            r"""(?:You have an error in your SQL syntax|Warning:\s+mysqli?_|"""
            r"""mysql_fetch_array|check the manual that corresponds to your (?:MySQL|MariaDB)|"""
            r"""Operand should contain 1 column\(s\))""",
            re.IGNORECASE,
        ),
    ),
    (
        "SQLite",
        re.compile(
            r"""(?:sqlite3\.OperationalError:|SQLite3::SQLException|unrecognized token:\s*['"]|"""
            r"""near\s+['"][^'"]+['"]:\s+syntax error|no such (?:table|column):)""",
            re.IGNORECASE,
        ),
    ),
    (
        "Microsoft SQL Server",
        re.compile(
            r"""(?:Unclosed quotation mark before the character string|"""
            r"""Line \d+: Incorrect syntax near|Microsoft OLE DB Provider for SQL Server|"""
            r"""Conversion failed when converting the varchar value)""",
            re.IGNORECASE,
        ),
    ),
    (
        "Oracle",
        re.compile(
            r"""(?:ORA-00933:\s*SQL command not properly ended|"""
            r"""ORA-00936:\s*missing expression|"""
            r"""ORA-01756:\s*quoted string not properly terminated)""",
            re.IGNORECASE,
        ),
    ),
    (
        "MongoDB / NoSQL",
        re.compile(
            r"""(?:MongoError:|BSONTypeError:|can't convert from BSON type|"""
            r"""SyntaxError:\s*Unexpected identifier|Cast to ObjectId failed for value)""",
            re.IGNORECASE,
        ),
    ),
    (
        "GraphQL",
        re.compile(
            r"""(?:Syntax Error: Unexpected|Field "[^"]+" is not defined by type|"""
            r"""Cannot query field "[^"]+" on type|Variable "\$[^"]+" of required type)""",
            re.IGNORECASE,
        ),
    ),
)

_STACK_TRACE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Python/Django",
        re.compile(
            r"""(?:Traceback \(most recent call last\):|django\.core\.exceptions\.|"""
            r"""ZeroDivisionError:|NameError:\s*name\s*['"]\w+['"]\s*is not defined)""",
            re.IGNORECASE,
        ),
    ),
    (
        "Python/Flask/Werkzeug",
        re.compile(
            r"""(?:Werkzeug Debugger|Builtin traceback:|<div class="traceback">)""",
            re.IGNORECASE,
        ),
    ),
    (
        "Java/Spring",
        re.compile(
            r"""(?:org\.springframework\.|java\.lang\.\w+Exception|"""
            r"""Whitelabel Error Page|at java\.base\/|Servlet\.service\(\) for servlet)""",
            re.IGNORECASE,
        ),
    ),
    (
        "Node.js/Express",
        re.compile(
            r"""(?:ReferenceError:\s*\w+ is not defined|"""
            r"""TypeError:\s*Cannot read propert\w+ of (?:undefined|null)|"""
            r"""UnhandledPromiseRejection|at Module\._compile|at Function\.Module\._load)""",
            re.IGNORECASE,
        ),
    ),
    (
        "PHP",
        re.compile(
            r"""(?:Fatal error:|Parse error:\s*syntax error|"""
            r"""Warning:\s*include\([^)]*\): failed to open stream|Exception in \/var\/www\/)""",
            re.IGNORECASE,
        ),
    ),
    (
        "Ruby on Rails",
        re.compile(
            r"""(?:ActionController::RoutingError|ActiveRecord::RecordNotFound|"""
            r"""ActionView::Template::Error)""",
            re.IGNORECASE,
        ),
    ),
    (
        "ASP.NET",
        re.compile(
            r"""(?:Server Error in '/' Application|System\.Web\.HttpException|"""
            r"""System\.NullReferenceException)""",
            re.IGNORECASE,
        ),
    ),
)

_INTERNAL_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"""(?:\/var\/www\/[a-zA-Z0-9_\-\.\/]+|\/home\/[a-zA-Z0-9_\-\.]+\/[a-zA-Z0-9_\-\.\/]+|"""
        r"""\/app\/[a-zA-Z0-9_\-\.\/]+)"""
    ),
    re.compile(r"[a-zA-Z]:\\(?:inetpub|Users|Windows|Program Files)\\[a-zA-Z0-9_\-\.\\]+"),
)


def detect_runtime_anomalies(
    status_code: int,
    headers: dict[str, str] | None,
    body: str,
) -> dict[str, Any] | None:
    """Detect database syntax errors, framework stack traces, and internal path leaks."""
    _ = (status_code, headers)
    if not body:
        return None
    sample = body[:65536]

    db_errors: list[dict[str, str]] = []
    for engine, pattern in _DATABASE_ERROR_PATTERNS:
        match = pattern.search(sample)
        if match:
            db_errors.append({"engine": engine, "snippet": match.group(0)[:160]})

    stack_traces: list[dict[str, str]] = []
    for framework, pattern in _STACK_TRACE_PATTERNS:
        match = pattern.search(sample)
        if match:
            stack_traces.append({"framework": framework, "snippet": match.group(0)[:160]})

    internal_paths: list[str] = []
    for pattern in _INTERNAL_PATH_PATTERNS:
        matches = pattern.findall(sample)
        for m in matches:
            if m not in internal_paths:
                internal_paths.append(m[:120])
            if len(internal_paths) >= 5:
                break
        if len(internal_paths) >= 5:
            break

    if not db_errors and not stack_traces and not internal_paths:
        return None

    return {
        "database_syntax_errors": db_errors,
        "stack_traces": stack_traces,
        "internal_path_leaks": internal_paths,
        "diagnostic_summary": (
            f"Detected {len(db_errors)} database error(s), {len(stack_traces)} stack trace(s), "
            f"and {len(internal_paths)} internal path leak(s) in response."
        ),
    }


_DANGEROUS_XSS_CHARS = ("<", ">", '"', "'", "`", "\\", "(", ")", ";", "=")


def _classify_reflection_context(
    body: str,
    needle: str,
    resp_headers: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Classify the syntactic HTML/JS reflection context and surviving characters."""
    pos = body.find(needle)
    unquoted = unquote(needle)
    matched_needle = needle
    if pos == -1 and unquoted != needle:
        pos = body.find(unquoted)
        if pos != -1:
            matched_needle = unquoted

    if pos == -1:
        return {"needle": needle, "reflected": False, "context": "none"}

    before = body[:pos]
    after = body[pos + len(matched_needle) :]
    window_before = before[-250:]
    window_after = after[:250]

    headers_lower = {str(k).lower(): str(v).lower() for k, v in (resp_headers or {}).items()}
    ct = headers_lower.get("content-type", "")
    nosniff = "nosniff" in headers_lower.get("x-content-type-options", "")
    is_non_html = bool(
        ct and not any(h_type in ct for h_type in ("text/html", "application/xhtml+xml"))
    )

    context = "html_text_node"
    if is_non_html and nosniff:
        context = "non_html_nosniff"
    else:
        comment_open = before.rfind("<!--")
        comment_close = before.rfind("-->")
        if comment_open != -1 and (comment_close == -1 or comment_close < comment_open):
            context = "html_comment"
        else:
            script_open = before.rfind("<script")
            script_close = before.rfind("</script")
            if script_open != -1 and (script_close == -1 or script_close < script_open):
                open_tag = before[script_open : before.find(">", script_open) + 1]
                if any(t in open_tag.lower() for t in ("application/json", "importmap", "speculationrules")):
                    context = "script_json_or_config_block"
                elif window_before.endswith(('"', "'")):
                    context = "inline_script_string"
                elif window_before.endswith("`"):
                    context = "inline_script_template_literal"
                else:
                    context = "inline_script_code"
            else:
                tag_open = before.rfind("<")
                tag_close = before.rfind(">")
                if tag_open != -1 and (tag_close == -1 or tag_close < tag_open):
                    tag_chunk = before[tag_open:]
                    if re.search(r"""\b(?:href|src|action|formaction|data)\s*=\s*['"]?[^'">]*$""", tag_chunk, re.IGNORECASE):
                        context = "url_attribute"
                    elif re.search(r"""\bon[a-zA-Z]+\s*=\s*['"]?[^'">]*$""", tag_chunk, re.IGNORECASE):
                        context = "event_handler_attribute"
                    elif tag_chunk.endswith('"'):
                        context = "html_attribute_double_quoted"
                    elif tag_chunk.endswith("'"):
                        context = "html_attribute_single_quoted"
                    else:
                        context = "html_attribute_unquoted"

    surviving_chars = [ch for ch in _DANGEROUS_XSS_CHARS if ch in matched_needle and ch in body[pos : pos + len(matched_needle)]]
    escaped_with_entities = any(
        ent in window_before or ent in window_after
        for ent in ("&lt;", "&gt;", "&quot;", "&#39;", "&#x27;")
    )

    return {
        "needle": needle,
        "reflected": True,
        "context": context,
        "surviving_special_chars": surviving_chars,
        "html_entities_observed": escaped_with_entities,
        "reflection_snippet": (window_before[-60:] + matched_needle + window_after[:60]).strip()[:180],
    }


def compute_response_diff(
    baseline_resp: dict[str, Any] | None,
    replay_resp: dict[str, Any] | None,
    modifications: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Compute a compact differential summary between baseline and replayed HTTP responses."""
    if baseline_resp is None or replay_resp is None:
        return None
    base_status = int(baseline_resp.get("status_code") or 0)
    rep_status = int(replay_resp.get("status_code") or 0)
    base_len = int(baseline_resp.get("length") or 0)
    rep_len = int(replay_resp.get("length") or 0)
    base_body = str(baseline_resp.get("body") or "")
    rep_body = str(replay_resp.get("body") or "")

    similarity = (
        1.0
        if base_body == rep_body
        else round(difflib.SequenceMatcher(None, base_body[:4096], rep_body[:4096]).ratio(), 4)
    )

    candidate_needles: list[str] = []
    mods = modifications or {}
    for field in ("params", "headers", "cookies"):
        mapping = mods.get(field)
        if isinstance(mapping, dict):
            for val in mapping.values():
                if isinstance(val, str) and len(val) >= 3:
                    candidate_needles.append(val)
                elif isinstance(val, list):
                    candidate_needles.extend(
                        str(item) for item in val if isinstance(item, str) and len(item) >= 3
                    )
    body_mod = mods.get("body")
    if isinstance(body_mod, str) and 3 <= len(body_mod) <= 120:
        candidate_needles.append(body_mod)

    reflected = sorted(
        {
            needle
            for needle in candidate_needles
            if (needle in rep_body or unquote(needle) in rep_body)
            and needle not in base_body
            and unquote(needle) not in base_body
        }
    )

    rep_headers = replay_resp.get("headers") if isinstance(replay_resp.get("headers"), dict) else {}
    contexts = [_classify_reflection_context(rep_body, needle, rep_headers) for needle in reflected]

    diff: dict[str, Any] = {
        "baseline_status_code": base_status,
        "replay_status_code": rep_status,
        "status_changed": base_status != rep_status,
        "baseline_length": base_len,
        "replay_length": rep_len,
        "length_delta": rep_len - base_len,
        "body_similarity_ratio": similarity,
        "reflected_modifications": reflected,
        "reflection_contexts": contexts,
    }

    waf = detect_waf_block(rep_status, replay_resp.get("headers"), rep_body)
    if waf:
        diff["waf_detection"] = waf

    anomalies = detect_runtime_anomalies(rep_status, replay_resp.get("headers"), rep_body)
    if anomalies:
        diff["runtime_anomalies"] = anomalies

    return diff


_REPLAY_SEND_TIMEOUT_SECONDS = 30.0


async def replay_send_raw(
    client: CaidoClient,
    *,
    raw: bytes,
    connection: ConnectionInfoInput,
) -> dict[str, Any]:
    from caido_sdk_client.types import ReplaySendOptions

    started = time.time()
    # Create an empty replay session, then dispatch via ``send()``.
    # Passing ``CreateReplaySessionFromRaw`` here would also seed a stored
    # entry on the server side, leading the caller to observe two history
    # rows per call (one without response from the create-step seed, one
    # with response from the actual send). The empty-create + send flow
    # produces exactly one dispatched request.
    session = await client.replay.sessions.create()
    try:
        result = await asyncio.wait_for(
            client.replay.send(
                session.id,
                ReplaySendOptions(raw=raw, connection=connection),
            ),
            timeout=_REPLAY_SEND_TIMEOUT_SECONDS,
        )
    except TimeoutError:
        elapsed_ms = int((time.time() - started) * 1000)
        return {
            "session_id": str(session.id),
            "request_id": None,
            "status": "ERROR",
            "error": (
                f"Caido replay dispatch did not complete within "
                f"{_REPLAY_SEND_TIMEOUT_SECONDS:.0f}s — the target may be "
                "unroutable from the sandbox, or Caido's outbound HTTP client "
                "is stalled; check the target host/port and retry"
            ),
            "elapsed_ms": elapsed_ms,
            "response_raw": None,
        }
    except Exception as exc:  # noqa: BLE001
        elapsed_ms = int((time.time() - started) * 1000)
        return {
            "session_id": str(session.id),
            "request_id": None,
            "status": "ERROR",
            "error": f"Caido replay dispatch transport error: {exc!s}",
            "elapsed_ms": elapsed_ms,
            "response_raw": None,
        }
    elapsed_ms = int((time.time() - started) * 1000)
    entry_req = getattr(result.entry, "request", None)
    entry_req_id = getattr(entry_req, "id", None) if entry_req is not None else None
    response = getattr(result.entry, "response", None)
    response_raw = getattr(response, "raw", None) if response is not None else None
    return {
        "session_id": str(session.id),
        "request_id": str(entry_req_id) if entry_req_id is not None else None,
        "status": result.status,
        "error": result.error,
        "elapsed_ms": elapsed_ms,
        "response_raw": response_raw,
    }


async def scope_list(client: CaidoClient) -> Any:
    return await client.scope.list()


async def scope_get(client: CaidoClient, scope_id: str) -> Any:
    return await client.scope.get(scope_id)


async def scope_create(
    client: CaidoClient,
    *,
    name: str,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
) -> Any:
    from caido_sdk_client.types import CreateScopeOptions

    return await client.scope.create(
        CreateScopeOptions(
            name=name,
            allowlist=list(allowlist or []),
            denylist=list(denylist or []),
        ),
    )


async def scope_update(
    client: CaidoClient,
    scope_id: str,
    *,
    name: str,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
) -> Any:
    from caido_sdk_client.types import UpdateScopeOptions

    return await client.scope.update(
        scope_id,
        UpdateScopeOptions(
            name=name,
            allowlist=list(allowlist or []),
            denylist=list(denylist or []),
        ),
    )


async def scope_delete(client: CaidoClient, scope_id: str) -> None:
    await client.scope.delete(scope_id)


async def list_requests(
    *,
    httpql_filter: str | None = None,
    first: int = 50,
    after: str | None = None,
    sort_by: SortBy = "timestamp",
    sort_order: SortOrder = "desc",
    scope_id: str | None = None,
) -> Any:
    return await call_with_client(
        lambda client: list_requests_with_client(
            client,
            httpql_filter=httpql_filter,
            first=first,
            after=after,
            sort_by=sort_by,
            sort_order=sort_order,
            scope_id=scope_id,
        )
    )


async def view_request(request_id: str, *, part: RequestPart = "request") -> Any:
    return await call_with_client(
        lambda client: get_request_with_client(client, request_id, part=part)
    )


async def repeat_request(
    request_id: str,
    *,
    modifications: dict[str, Any] | None = None,
) -> dict[str, Any]:
    mods = modifications or {}

    async def _run(client: CaidoClient) -> dict[str, Any]:
        result = await get_request_with_client(client, request_id, part="request")
        if result is None or result.request.raw is None:
            raise ValueError(f"Request {request_id} not found")

        original = result.request
        raw_str = result.request.raw.decode("utf-8", errors="replace")
        components = parse_raw_request(raw_str)
        full_url = full_url_from_components(original, components, mods)
        modified = apply_modifications(components, mods, full_url)
        connection, raw = build_raw_request(
            method=modified["method"],
            url=modified["url"],
            headers=modified["headers"],
            body=modified["body"],
            preserve_framing=bool(modified.get("preserve_framing", False)),
            raw_headers=modified.get("raw_headers"),
        )
        replay = await replay_send_raw(client, raw=raw, connection=connection)
        baseline_resp_raw = (
            result.response.raw if getattr(result, "response", None) is not None else None
        )
        baseline_parsed = parse_raw_response(baseline_resp_raw)
        replay_parsed = parse_raw_response(replay.get("response_raw"))
        replay["diff_from_baseline"] = compute_response_diff(
            baseline_parsed,
            replay_parsed,
            mods,
        )
        return replay

    # A replay dispatches an actual HTTP request against the target; if the
    # transport dies mid-send the healed client must not re-apply it.
    return await call_with_client(_run, idempotent=False)


async def scope_rules(
    action: ScopeAction,
    *,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
    scope_id: str | None = None,
    scope_name: str | None = None,
) -> Any:
    async def _run(client: CaidoClient) -> Any:
        return await _scope_rules_with_client(
            client,
            action,
            allowlist=allowlist,
            denylist=denylist,
            scope_id=scope_id,
            scope_name=scope_name,
        )

    # create/update/delete mutate Caido state: heal the client but never
    # re-apply the mutation after a transport death.
    return await call_with_client(_run, idempotent=action in ("get", "list"))


async def _scope_rules_with_client(
    client: CaidoClient,
    action: ScopeAction,
    *,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
    scope_id: str | None = None,
    scope_name: str | None = None,
) -> Any:
    if action == "list":
        result = await scope_list(client)
    elif action == "get":
        if not scope_id:
            raise ValueError("scope_id required for get")
        result = await scope_get(client, scope_id)
    elif action == "create":
        if not scope_name:
            raise ValueError("scope_name required for create")
        result = await scope_create(
            client,
            name=scope_name,
            allowlist=allowlist,
            denylist=denylist,
        )
    elif action == "update":
        if not scope_id or not scope_name:
            raise ValueError("scope_id and scope_name required for update")
        result = await scope_update(
            client,
            scope_id,
            name=scope_name,
            allowlist=allowlist,
            denylist=denylist,
        )
    elif action == "delete":
        if not scope_id:
            raise ValueError("scope_id required for delete")
        await scope_delete(client, scope_id)
        result = {"deleted": scope_id}
    else:
        raise ValueError(f"Unknown action: {action}")
    return result


_SITEMAP_ROOTS_QUERY = """
query GetSitemapRoots($scopeId: ID) {
    sitemapRootEntries(scopeId: $scopeId) {
        edges { node {
            id kind label hasDescendants
            metadata { ... on SitemapEntryMetadataDomain { isTls port } }
            request { method path response { statusCode } }
        } }
        count { value }
    }
}
"""

_SITEMAP_DESCENDANTS_QUERY = """
query GetSitemapDescendants($parentId: ID!, $depth: SitemapDescendantsDepth!) {
    sitemapDescendantEntries(parentId: $parentId, depth: $depth) {
        edges { node {
            id kind label hasDescendants
            request { method path response { statusCode } }
        } }
        count { value }
    }
}
"""

_SITEMAP_ENTRY_QUERY = """
query GetSitemapEntry($id: ID!) {
    sitemapEntry(id: $id) {
        id kind label hasDescendants
        metadata { ... on SitemapEntryMetadataDomain { isTls port } }
        request { method path response { statusCode length roundtripTime } }
        requests(first: 30, order: {by: CREATED_AT, ordering: DESC}) {
            edges { node { method path response { statusCode length } } }
            count { value }
        }
    }
}
"""


def _clean_sitemap_metadata(node: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {
        "id": node["id"],
        "kind": node["kind"],
        "label": node["label"],
        "has_descendants": node["hasDescendants"],
    }
    meta = node.get("metadata")
    if isinstance(meta, dict) and (meta.get("isTls") is not None or meta.get("port")):
        meta_out: dict[str, Any] = {}
        if meta.get("isTls") is not None:
            meta_out["is_tls"] = meta["isTls"]
        if meta.get("port"):
            meta_out["port"] = meta["port"]
        cleaned["metadata"] = meta_out
    return cleaned


def _clean_sitemap_request_summary(req: dict[str, Any] | None) -> dict[str, Any] | None:
    """Same field names as ``list_requests`` emits for a request_summary."""
    if not req:
        return None
    out: dict[str, Any] = {}
    if req.get("method"):
        out["method"] = req["method"]
    if req.get("path"):
        out["path"] = req["path"]
    resp = req.get("response") or {}
    if resp.get("statusCode"):
        out["status_code"] = resp["statusCode"]
    return out or None


def _clean_sitemap_response(resp: dict[str, Any]) -> dict[str, Any]:
    """Same field names as ``list_requests`` emits for a response_summary."""
    out: dict[str, Any] = {}
    if resp.get("statusCode"):
        out["status_code"] = resp["statusCode"]
    if resp.get("length"):
        out["length"] = resp["length"]
    if resp.get("roundtripTime"):
        out["roundtrip_ms"] = resp["roundtripTime"]
    return out


async def list_sitemap_with_client(
    client: CaidoClient,
    *,
    scope_id: str | None = None,
    parent_id: str | None = None,
    depth: SitemapDepth = "DIRECT",
    page: int = 1,
    page_size: int = _SITEMAP_PAGE_SIZE,
) -> dict[str, Any]:
    """Browse Caido's discovered sitemap.

    The Caido GraphQL ``sitemap*Entries`` operations don't support native
    pagination, so we fetch all edges for the requested level and slice
    client-side.
    """
    if parent_id:
        raw = await client.graphql.query(
            _SITEMAP_DESCENDANTS_QUERY,
            variables={"parentId": parent_id, "depth": depth},
        )
        data = raw.get("sitemapDescendantEntries") or {}
    else:
        raw = await client.graphql.query(
            _SITEMAP_ROOTS_QUERY,
            variables={"scopeId": scope_id},
        )
        data = raw.get("sitemapRootEntries") or {}

    edges = data.get("edges") or []
    total = (data.get("count") or {}).get("value", 0)
    skip = max(0, (page - 1) * page_size)
    sliced = [edge["node"] for edge in edges[skip : skip + page_size]]

    cleaned: list[dict[str, Any]] = []
    for node in sliced:
        entry = _clean_sitemap_metadata(node)
        summary = _clean_sitemap_request_summary(node.get("request"))
        if summary:
            entry["request"] = summary
        cleaned.append(entry)

    total_pages = (total + page_size - 1) // page_size if total else 0
    return {
        "success": True,
        "entries": cleaned,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
        "total_count": total,
        "has_more": page < total_pages,
    }


async def view_sitemap_entry_with_client(
    client: CaidoClient,
    entry_id: str,
) -> dict[str, Any]:
    raw = await client.graphql.query(_SITEMAP_ENTRY_QUERY, variables={"id": entry_id})
    entry = raw.get("sitemapEntry")
    if not entry:
        return {"success": False, "error": f"Sitemap entry {entry_id} not found"}

    cleaned = _clean_sitemap_metadata(entry)
    primary = entry.get("request") or {}
    if primary:
        primary_clean: dict[str, Any] = {}
        if primary.get("method"):
            primary_clean["method"] = primary["method"]
        if primary.get("path"):
            primary_clean["path"] = primary["path"]
        if primary.get("response"):
            primary_clean["response"] = _clean_sitemap_response(primary["response"])
        if primary_clean:
            cleaned["request"] = primary_clean

    related = entry.get("requests") or {}
    related_edges = related.get("edges") or []
    related_nodes = [edge["node"] for edge in related_edges]
    related_clean = [
        summary
        for summary in (_clean_sitemap_request_summary(n) for n in related_nodes)
        if summary is not None
    ]
    cleaned["related_requests"] = {
        "requests": related_clean,
        "total_count": (related.get("count") or {}).get("value", 0),
    }
    return {"success": True, "entry": cleaned}


async def list_sitemap(
    *,
    scope_id: str | None = None,
    parent_id: str | None = None,
    depth: SitemapDepth = "DIRECT",
    page: int = 1,
    page_size: int = _SITEMAP_PAGE_SIZE,
) -> dict[str, Any]:
    return await call_with_client(
        lambda client: list_sitemap_with_client(
            client,
            scope_id=scope_id,
            parent_id=parent_id,
            depth=depth,
            page=page,
            page_size=page_size,
        )
    )


async def view_sitemap_entry(entry_id: str) -> dict[str, Any]:
    return await call_with_client(lambda client: view_sitemap_entry_with_client(client, entry_id))


def sync_caido_upstream_proxy(
    effective_proxy_url: str | None = None,
    enabled: bool = True,
    *,
    denylist: list[str] | None = None,
    caido_base_url: str | None = None,
) -> dict[str, Any]:
    """Synchronize external upstream proxy configuration with Caido's GraphQL engine.

    When enabled, configures Caido to route all intercepted traffic through the upstream proxy,
    chaining local sandbox requests to the external proxy network while bypassing challenge endpoints.
    When disabled or empty, removes all upstream proxies from Caido so traffic egresses directly.
    """
    base_url = (caido_base_url or caido_url()).rstrip("/")
    graphql_url = f"{base_url}/graphql"

    try:
        req = urllib.request.Request(  # noqa: S310
            graphql_url,
            data=json.dumps({"query": "mutation LoginAsGuest { loginAsGuest { token { accessToken } } }"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
            data = json.loads(resp.read())
        token = data["data"]["loginAsGuest"]["token"]["accessToken"]
    except Exception as exc:  # noqa: BLE001
        logger.debug("Caido upstream sync skipped (not reachable at %s): %s", graphql_url, exc)
        return {"synced": False, "reason": "Caido not reachable", "error": str(exc)}

    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
    }

    def _exec(query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"query": query}
        if variables:
            payload["variables"] = variables
        r = urllib.request.Request(graphql_url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")  # noqa: S310
        with urllib.request.urlopen(r, timeout=5) as resp:  # noqa: S310
            return json.loads(resp.read())

    try:
        list_res = _exec("{ upstreamProxiesHttp { id } }")
        existing = [p["id"] for p in list_res.get("data", {}).get("upstreamProxiesHttp", []) if isinstance(p, dict) and "id" in p]
        del_mut = "mutation DeleteUpstream($id: ID!) { deleteUpstreamProxyHttp(id: $id) { deletedId } }"
        for pid in existing:
            _exec(del_mut, {"id": pid})

        if not enabled or not effective_proxy_url:
            return {"synced": True, "active": False, "cleared": len(existing)}

        parsed = urlparse(effective_proxy_url)
        host = parsed.hostname
        if not host:
            return {"synced": False, "error": f"Invalid proxy URL: {effective_proxy_url}"}

        scheme = parsed.scheme.lower() if parsed.scheme else "http"
        port = parsed.port or (443 if scheme == "https" else 80)
        is_tls = scheme == "https"

        auth_input = None
        if parsed.username:
            auth_input = {
                "basic": {
                    "username": unquote(parsed.username),
                    "password": unquote(parsed.password or ""),
                }
            }

        effective_denylist = denylist if denylist is not None else [
            "challenges.cloudflare.com",
            "*.kasada.io",
            "client.datadome.co",
            "*.perimeterx.net",
            "*.humansecurity.com",
            "*.akamaized.net",
            "geo.captcha-delivery.com",
            "*.arkoselabs.com",
            "*.recaptcha.net",
            "*.hcaptcha.com",
        ]

        create_mut = """
        mutation CreateUpstream($input: CreateUpstreamProxyHttpInput!) {
          createUpstreamProxyHttp(input: $input) {
            proxy {
              id
              enabled
              connection {
                host
                port
                isTLS
              }
            }
          }
        }
        """
        inp: dict[str, Any] = {
            "enabled": True,
            "connection": {
                "host": host,
                "port": port,
                "isTLS": is_tls,
            },
            "allowlist": [],
            "denylist": effective_denylist,
        }
        if auth_input:
            inp["auth"] = auth_input

        create_res = _exec(create_mut, {"input": inp})
        proxy_obj = create_res.get("data", {}).get("createUpstreamProxyHttp", {}).get("proxy")
        if not proxy_obj:
            err_msg = create_res.get("errors") or "Failed to create upstream proxy in Caido"
            return {"synced": False, "error": str(err_msg)}

        return {
            "synced": True,
            "active": True,
            "proxy_id": proxy_obj["id"],
            "host": host,
            "port": port,
            "isTLS": is_tls,
            "has_auth": bool(auth_input),
        }
    except Exception as exc:  # noqa: BLE001
        logger.debug("Failed executing Caido upstream sync: %s", exc)
        return {"synced": False, "error": str(exc)}


__all__ = [
    "RequestPart",
    "ScopeAction",
    "SitemapDepth",
    "SortBy",
    "SortOrder",
    "close_client",
    "get_client",
    "list_requests",
    "list_sitemap",
    "repeat_request",
    "scope_rules",
    "sync_caido_upstream_proxy",
    "view_request",
    "view_sitemap_entry",
]
