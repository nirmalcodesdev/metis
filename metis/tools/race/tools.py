"""Barrier-synchronized / last-byte-sync HTTP race condition executor.

Implements the PortSwigger / XBOW last-byte synchronization technique for
testing sub-millisecond TOCTOU race conditions (coupon double-spend, balance
overdraft, single-use token reuse, rate-limit bypass):
1. Opens ``concurrency`` parallel TCP/TLS connections to the target.
2. Sends the entire HTTP request except the final byte on every stream so all
   connections are pre-warmed and buffered at the server.
3. Synchronizes all tasks on an ``asyncio.Barrier`` (plus optional pre-release
   settle pause) and flushes the final byte across every stream simultaneously
   with ``TCP_NODELAY``.
"""

from __future__ import annotations

import asyncio
import json
import socket
import ssl
import time
from collections import Counter
from typing import Any
from urllib.parse import urlparse

from agents import function_tool


_MAX_RACE_CONCURRENCY = 40
_MIN_RACE_CONCURRENCY = 2


def _build_race_payload(
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None,
    body: str,
) -> tuple[str, int, bool, bytes]:
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid HTTP/HTTPS URL: {url}")
    is_tls = parsed.scheme.lower() == "https"
    host = parsed.hostname
    port = parsed.port or (443 if is_tls else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
    hdrs.setdefault("Host", parsed.netloc)
    hdrs.setdefault("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0")
    hdrs.setdefault("Connection", "close")

    body_bytes = (body or "").encode("utf-8")
    # Remove any conflicting Content-Length and set exact length
    hdrs = {k: v for k, v in hdrs.items() if k.lower() != "content-length"}
    if body_bytes or method.upper() in {"POST", "PUT", "PATCH"}:
        hdrs["Content-Length"] = str(len(body_bytes))

    head_lines = [f"{method.upper()} {path} HTTP/1.1"]
    head_lines.extend(f"{k}: {v}" for k, v in hdrs.items())
    raw = ("\r\n".join(head_lines) + "\r\n\r\n").encode("utf-8") + body_bytes
    return host, port, is_tls, raw


def _parse_status_and_length(raw_resp: bytes) -> tuple[int, int, str]:
    if not raw_resp:
        return 0, 0, ""
    head, _, body = raw_resp.partition(b"\r\n\r\n")
    first_line = head.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
    parts = first_line.split(" ", 2)
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    preview = body[:240].decode("utf-8", errors="replace")
    return status, len(body), preview


async def execute_race_burst(
    *,
    url: str,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    body: str = "",
    concurrency: int = 15,
    expected_max_successes: int = 1,
    timeout_seconds: float = 10.0,
) -> dict[str, Any]:
    """Execute a last-byte-synchronized parallel HTTP burst and evaluate TOCTOU outcome."""
    bounded_n = max(_MIN_RACE_CONCURRENCY, min(_MAX_RACE_CONCURRENCY, int(concurrency)))
    host, port, is_tls, raw_request = _build_race_payload(
        method=method,
        url=url,
        headers=headers,
        body=body,
    )
    prefix_bytes = raw_request[:-1]
    last_byte = raw_request[-1:]

    ssl_ctx: ssl.SSLContext | None = None
    if is_tls:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    barrier = asyncio.Barrier(bounded_n)
    release_timestamps: list[float] = []

    async def _worker(worker_id: int) -> dict[str, Any]:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx),
            timeout=timeout_seconds,
        )
        try:
            sock = writer.get_extra_info("socket")
            if sock is not None:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

            # Stage 1: send all bytes except the final byte
            if prefix_bytes:
                writer.write(prefix_bytes)
                await writer.drain()

            # Wait until all N streams have staged their prefix bytes
            await asyncio.wait_for(barrier.wait(), timeout=timeout_seconds)

            # Stage 2: release final byte simultaneously
            t_release = time.perf_counter()
            release_timestamps.append(t_release)
            writer.write(last_byte)
            await writer.drain()

            raw_resp = await asyncio.wait_for(reader.read(65536), timeout=timeout_seconds)
            elapsed_ms = round((time.perf_counter() - t_release) * 1000.0, 2)
            status, body_len, preview = _parse_status_and_length(raw_resp)
            return {
                "worker_id": worker_id,
                "status_code": status,
                "body_length": body_len,
                "elapsed_ms": elapsed_ms,
                "body_preview": preview,
            }
        finally:
            writer.close()

    results = await asyncio.gather(
        *(_worker(i) for i in range(bounded_n)),
        return_exceptions=True,
    )

    completed: list[dict[str, Any]] = []
    errors: list[str] = []
    for item in results:
        if isinstance(item, BaseException):
            errors.append(str(item))
        elif isinstance(item, dict):
            completed.append(item)

    status_counts = Counter(r["status_code"] for r in completed if r["status_code"] > 0)
    success_2xx = sum(count for code, count in status_counts.items() if 200 <= code < 300)
    sync_spread_ms = (
        round((max(release_timestamps) - min(release_timestamps)) * 1000.0, 3)
        if len(release_timestamps) >= 2
        else 0.0
    )
    race_window_hit = success_2xx > max(1, int(expected_max_successes))

    return {
        "success": True,
        "url": url,
        "method": method.upper(),
        "concurrency": bounded_n,
        "completed_requests": len(completed),
        "error_count": len(errors),
        "sync_spread_ms": sync_spread_ms,
        "status_histogram": {str(k): v for k, v in sorted(status_counts.items())},
        "success_2xx_count": success_2xx,
        "expected_max_successes": int(expected_max_successes),
        "race_window_hit": race_window_hit,
        "verdict": (
            "potential_toctou_race_confirmed"
            if race_window_hit
            else "invariant_held_or_no_2xx_excess"
        ),
        "sample_responses": completed[:6],
        "errors": errors[:3],
    }


@function_tool(strict_mode=False)
async def send_race_burst(
    url: str,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    body: str = "",
    concurrency: int = 15,
    expected_max_successes: int = 1,
    timeout_seconds: float = 10.0,
) -> str:
    """Execute a last-byte-synchronized parallel HTTP burst to test TOCTOU race conditions.

    Pre-warms ``concurrency`` parallel connections, transmits the entire HTTP request
    except the final byte on every stream, waits at a synchronization barrier, and
    releases the final byte across all streams simultaneously (`TCP_NODELAY`).
    Use this for single-use coupons, balance transfers, gift-card redemptions,
    rate-limited OTPs, and state-transition endpoints.

    Args:
        url: Full target HTTP/HTTPS URL to test.
        method: HTTP verb (default ``POST``).
        headers: Optional dict of HTTP request headers (cookies, Authorization, Content-Type).
        body: Optional request body string.
        concurrency: Number of synchronized parallel streams (2 to 40, default 15).
        expected_max_successes: Maximum number of ``2xx`` responses expected if locking
            is properly enforced (default ``1`` for single-use operations).
        timeout_seconds: Per-stream socket timeout in seconds (default 10.0).
    """
    try:
        outcome = await execute_race_burst(
            url=url,
            method=method,
            headers=headers,
            body=body,
            concurrency=concurrency,
            expected_max_successes=expected_max_successes,
            timeout_seconds=timeout_seconds,
        )
        return json.dumps(outcome, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001
        return json.dumps({"success": False, "error": f"send_race_burst failed: {exc}"})
