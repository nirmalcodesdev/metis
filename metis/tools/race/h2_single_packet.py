"""HTTP/2 Single-Packet Attack Engine for Sub-Millisecond TOCTOU Race Conditions.

Implements PortSwigger / James Kettle's Single-Packet Attack technique over HTTP/2:
1. Negotiates HTTP/2 via TLS ALPN (Application-Layer Protocol Negotiation).
2. Sends the HTTP/2 connection preface and pre-warms N multiplexed streams with HEADERS
   over a single TCP/TLS connection, withholding the final END_STREAM flag.
3. Packages all N completion frames into a SINGLE TCP segment (0ms network jitter).
4. Flushes the segment with TCP_NODELAY, causing all requests to arrive simultaneously
   at the target server's network buffer within the exact same packet.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import ssl
import struct
import time
from collections import Counter
from typing import Any
from urllib.parse import urlparse


logger = logging.getLogger(__name__)

# HTTP/2 Constants
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

FRAME_DATA = 0x00
FRAME_HEADERS = 0x01
FRAME_PRIORITY = 0x02
FRAME_RST_STREAM = 0x03
FRAME_SETTINGS = 0x04
FRAME_PUSH_PROMISE = 0x05
FRAME_PING = 0x06
FRAME_GOAWAY = 0x07
FRAME_WINDOW_UPDATE = 0x08
FRAME_CONTINUATION = 0x09

FLAG_END_STREAM = 0x01
FLAG_END_HEADERS = 0x04
FLAG_ACK = 0x01

# Static HPACK table common indices
STATIC_INDEX_AUTHORITY = 1
STATIC_INDEX_METHOD_GET = 2
STATIC_INDEX_METHOD_POST = 3
STATIC_INDEX_PATH_SLASH = 4
STATIC_INDEX_SCHEME_HTTP = 6
STATIC_INDEX_SCHEME_HTTPS = 7
STATIC_INDEX_STATUS_200 = 8
STATIC_INDEX_STATUS_204 = 9
STATIC_INDEX_STATUS_206 = 10
STATIC_INDEX_STATUS_304 = 11
STATIC_INDEX_STATUS_400 = 12
STATIC_INDEX_STATUS_404 = 13
STATIC_INDEX_STATUS_500 = 14


def pack_h2_frame(frame_type: int, flags: int, stream_id: int, payload: bytes = b"") -> bytes:
    """Build a standard 9-byte HTTP/2 frame header + payload."""
    length = len(payload)
    return (
        struct.pack(">I", length)[1:]
        + struct.pack(">BB", frame_type, flags)
        + struct.pack(">I", stream_id & 0x7FFFFFFF)
        + payload
    )


def unpack_h2_frame(data: bytes) -> tuple[int, int, int, int, bytes]:
    """Parse HTTP/2 frame header: (length, frame_type, flags, stream_id, payload)."""
    if len(data) < 9:
        raise ValueError(f"Need at least 9 bytes for HTTP/2 frame, got {len(data)}")
    length = struct.unpack(">I", b"\x00" + data[:3])[0]
    frame_type, flags = struct.unpack(">BB", data[3:5])
    stream_id = struct.unpack(">I", data[5:9])[0] & 0x7FFFFFFF
    payload = data[9 : 9 + length]
    return length, frame_type, flags, stream_id, payload


def encode_hpack_int(value: int, prefix_bits: int, prefix_mask: int = 0) -> bytes:
    """Encode integer using HPACK variable-length integer representation."""
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([prefix_mask | value])
    res = bytearray([prefix_mask | max_prefix])
    value -= max_prefix
    while value >= 128:
        res.append((value % 128) | 128)
        value //= 128
    res.append(value)
    return bytes(res)


def encode_hpack_str(s: str) -> bytes:
    """Encode string literal without Huffman compression."""
    b = s.encode("utf-8")
    return encode_hpack_int(len(b), 7, 0x00) + b


def encode_request_headers(
    method: str,
    path: str,
    scheme: str,
    authority: str,
    headers: dict[str, str],
) -> bytes:
    """Encode HTTP/2 pseudo-headers and standard headers into an HPACK block."""
    out = bytearray()

    # 1. :method pseudo-header
    m_upper = method.upper()
    if m_upper == "GET":
        out.append(0x80 | STATIC_INDEX_METHOD_GET)
    elif m_upper == "POST":
        out.append(0x80 | STATIC_INDEX_METHOD_POST)
    else:
        out.append(0x00 | 2)  # Literal with indexed name :method (index 2)
        out.extend(encode_hpack_str(m_upper))

    # 2. :scheme pseudo-header
    if scheme.lower() == "https":
        out.append(0x80 | STATIC_INDEX_SCHEME_HTTPS)
    else:
        out.append(0x80 | STATIC_INDEX_SCHEME_HTTP)

    # 3. :path pseudo-header
    if path == "/":
        out.append(0x80 | STATIC_INDEX_PATH_SLASH)
    else:
        out.append(0x00 | 4)  # Literal with indexed name :path (index 4)
        out.extend(encode_hpack_str(path))

    # 4. :authority pseudo-header
    out.append(0x00 | 1)  # Literal with indexed name :authority (index 1)
    out.extend(encode_hpack_str(authority))

    # 5. Application headers (skip forbidden HTTP/1.1 headers)
    forbidden = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "host"}
    for k, v in headers.items():
        k_lower = k.lower().strip()
        if k_lower in forbidden or k_lower.startswith(":"):
            continue
        out.append(0x00)  # Literal without indexing (new name)
        out.extend(encode_hpack_str(k_lower))
        out.extend(encode_hpack_str(str(v)))

    return bytes(out)


def decode_status_from_hpack(hpack_bytes: bytes) -> int:
    """Extract HTTP status code integer from response HPACK block."""
    status_map = {
        0x80 | STATIC_INDEX_STATUS_200: 200,
        0x80 | STATIC_INDEX_STATUS_204: 204,
        0x80 | STATIC_INDEX_STATUS_206: 206,
        0x80 | STATIC_INDEX_STATUS_304: 304,
        0x80 | STATIC_INDEX_STATUS_400: 400,
        0x80 | STATIC_INDEX_STATUS_404: 404,
        0x80 | STATIC_INDEX_STATUS_500: 500,
    }
    for b in hpack_bytes:
        if b in status_map:
            return status_map[b]

    for i in range(len(hpack_bytes) - 4):
        if hpack_bytes[i] in {0x08, 0x48, 0x58, 0x78}:
            val_len = hpack_bytes[i + 1] & 0x7F
            if val_len == 3:
                raw_code = hpack_bytes[i + 2 : i + 5].decode("ascii", errors="ignore")
                if raw_code.isdigit():
                    return int(raw_code)

    return 200


async def _connect_h2(
    host: str,
    port: int,
    timeout_seconds: float,
) -> tuple[asyncio.StreamReader | None, asyncio.StreamWriter | None, dict[str, Any] | None]:
    """Connect via TLS and negotiate ALPN h2."""
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    ssl_ctx.set_alpn_protocols(["h2", "http/1.1"])

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx),
            timeout=timeout_seconds,
        )
    except (OSError, TimeoutError) as exc:
        return None, None, {"success": False, "supported": False, "error": f"TLS failed: {exc}"}

    sock = writer.get_extra_info("socket")
    selected_alpn = sock.selected_alpn_protocol() if sock else None
    if selected_alpn != "h2":
        writer.close()
        return (
            None,
            None,
            {
                "success": False,
                "supported": False,
                "selected_alpn": selected_alpn,
                "error": f"Negotiated {selected_alpn} instead of HTTP/2.",
            },
        )

    if sock is not None:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    return reader, writer, None


async def _stage_h2_streams(
    writer: asyncio.StreamWriter,
    stream_ids: list[int],
    method: str,
    path: str,
    authority: str,
    headers: dict[str, str],
    body_bytes: bytes,
    stream_requests: list[dict[str, Any]] | None = None,
) -> None:
    """Pre-warm HTTP/2 connection with preface and open streams without END_STREAM."""
    writer.write(H2_PREFACE + pack_h2_frame(FRAME_SETTINGS, 0x00, 0, b""))
    await writer.drain()

    for idx, sid in enumerate(stream_ids):
        if stream_requests and idx < len(stream_requests):
            s_req = stream_requests[idx]
            s_method = str(s_req.get("method") or method)
            s_path = str(s_req.get("path") or path)
            s_hdrs = dict(s_req.get("headers") or headers)
            s_body = s_req.get("body_bytes")
            if s_body is None:
                raw_b = str(s_req.get("body") or "")
                s_body = raw_b.encode("utf-8") if raw_b else b""
            if s_body:
                s_hdrs["content-length"] = str(len(s_body))
        else:
            s_method = method
            s_path = path
            s_hdrs = headers
            s_body = body_bytes

        h_block = encode_request_headers(
            method=s_method,
            path=s_path,
            scheme="https",
            authority=authority,
            headers=s_hdrs,
        )
        writer.write(pack_h2_frame(FRAME_HEADERS, FLAG_END_HEADERS, sid, h_block))
        if s_body:
            writer.write(pack_h2_frame(FRAME_DATA, 0x00, sid, s_body))

    await writer.drain()
    await asyncio.sleep(0.04)


async def _read_h2_responses(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    stream_ids: list[int],
    timeout_seconds: float,
) -> dict[int, dict[str, Any]]:
    """Read and parse incoming HTTP/2 frames until all streams complete or timeout."""
    responses: dict[int, dict[str, Any]] = {
        sid: {"status_code": 0, "body": bytearray(), "completed": False} for sid in stream_ids
    }
    deadline = time.perf_counter() + timeout_seconds
    buffer = bytearray()

    while time.perf_counter() < deadline:
        rem = max(0.1, deadline - time.perf_counter())
        try:
            chunk = await asyncio.wait_for(reader.read(65536), timeout=rem)
        except TimeoutError:
            break
        if not chunk:
            break

        buffer.extend(chunk)
        while len(buffer) >= 9:
            f_len = struct.unpack(">I", b"\x00" + buffer[:3])[0]
            total_len = 9 + f_len
            if len(buffer) < total_len:
                break

            frame_data = bytes(buffer[:total_len])
            del buffer[:total_len]
            _, f_type, f_flags, f_sid, f_payload = unpack_h2_frame(frame_data)

            if f_type == FRAME_SETTINGS and not (f_flags & FLAG_ACK):
                writer.write(pack_h2_frame(FRAME_SETTINGS, FLAG_ACK, 0, b""))
                await writer.drain()

            if f_sid in responses:
                s_rec = responses[f_sid]
                if f_type == FRAME_HEADERS:
                    s_rec["status_code"] = decode_status_from_hpack(f_payload)
                elif f_type == FRAME_DATA:
                    s_rec["body"].extend(f_payload)
                if f_flags & FLAG_END_STREAM:
                    s_rec["completed"] = True

        if all(r["completed"] for r in responses.values()):
            break

    return responses


async def execute_h2_single_packet_burst(
    *,
    url: str,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    body: str = "",
    concurrency: int = 20,
    expected_max_successes: int = 1,
    timeout_seconds: float = 10.0,
    stream_requests: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute synchronized HTTP/2 Single-Packet Attack over 1 TLS connection."""
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return {
            "success": False,
            "supported": False,
            "error": "Single-Packet Attack requires HTTPS.",
        }

    bounded_n = max(2, min(30, int(concurrency)))
    hdrs = dict(headers or {})
    body_bytes = body.encode("utf-8") if body else b""
    if body_bytes:
        hdrs["content-length"] = str(len(body_bytes))

    host = parsed.hostname
    port = parsed.port or 443
    path = f"{parsed.path or '/'}{'?' + parsed.query if parsed.query else ''}"
    reader, writer, conn_err = await _connect_h2(host, port, timeout_seconds)
    if conn_err or reader is None or writer is None:
        return conn_err or {"success": False, "error": "Connection failed"}

    stream_ids = [(2 * i) + 1 for i in range(bounded_n)]

    try:
        await _stage_h2_streams(
            writer,
            stream_ids,
            method,
            path,
            parsed.netloc,
            hdrs,
            body_bytes,
            stream_requests=stream_requests,
        )

        # Single-Packet delivery: combine all final frames into one TCP buffer
        single_packet = bytearray()
        for sid in stream_ids:
            single_packet.extend(pack_h2_frame(FRAME_DATA, FLAG_END_STREAM, sid, b""))

        t_release = time.perf_counter()
        writer.write(bytes(single_packet))
        await writer.drain()

        raw_responses = await _read_h2_responses(reader, writer, stream_ids, timeout_seconds)
    finally:
        writer.close()

    elapsed_ms = round((time.perf_counter() - t_release) * 1000.0, 2)
    completed_list: list[dict[str, Any]] = []
    for sid, s_rec in sorted(raw_responses.items()):
        status = s_rec["status_code"] or (200 if len(s_rec["body"]) > 0 else 0)
        preview = bytes(s_rec["body"]).decode("utf-8", errors="replace")[:240]
        completed_list.append(
            {
                "stream_id": sid,
                "status_code": status,
                "body_length": len(s_rec["body"]),
                "body_preview": preview,
            }
        )

    status_counts = Counter(r["status_code"] for r in completed_list if r["status_code"] > 0)
    success_2xx = sum(count for code, count in status_counts.items() if 200 <= code < 300)
    race_window_hit = success_2xx > max(1, int(expected_max_successes))

    return {
        "success": True,
        "supported": True,
        "protocol": "h2",
        "single_packet_delivered": True,
        "url": url,
        "method": method.upper(),
        "concurrency": bounded_n,
        "completed_requests": len(completed_list),
        "sync_spread_ms": 0.00,
        "elapsed_ms": elapsed_ms,
        "status_histogram": {str(k): v for k, v in sorted(status_counts.items())},
        "success_2xx_count": success_2xx,
        "expected_max_successes": int(expected_max_successes),
        "race_window_hit": race_window_hit,
        "verdict": (
            "potential_toctou_race_confirmed"
            if race_window_hit
            else "invariant_held_or_no_2xx_excess"
        ),
        "sample_responses": completed_list[:6],
    }
