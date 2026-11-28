"""Probes must report what they observed, so these tests use real sockets."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import TYPE_CHECKING

import pytest

from metis.interface.web.probe import probe_profile


if TYPE_CHECKING:
    from collections.abc import Iterator


class _ModelsHandler(BaseHTTPRequestHandler):
    """A tiny stand-in for an OpenAI-compatible /models endpoint."""

    expected = ""
    status = 200

    def do_GET(self) -> None:
        if self.path != "/v1/models":
            self.send_response(404)
            self.end_headers()
            return
        if self.headers.get("Authorization") != f"Bearer {self.expected}":
            self.send_response(401)
            self.end_headers()
            return
        payload = json.dumps({"data": []}).encode()
        self.send_response(self.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args: object) -> None:  # noqa: ARG002 - silence the access log
        return


@pytest.fixture
def llm_gateway() -> Iterator[tuple[str, _ModelsHandler]]:
    _ModelsHandler.expected = "sk-good"
    server = HTTPServer(("127.0.0.1", 0), _ModelsHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/v1", _ModelsHandler
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def test_llm_probe_accepts_a_valid_key(llm_gateway: tuple[str, _ModelsHandler]) -> None:
    base, _ = llm_gateway
    result = probe_profile("llm", {"api_key": "sk-good", "api_base": base})
    assert result.ok is True
    assert "200" in result.detail


def test_llm_probe_rejects_a_bad_key(llm_gateway: tuple[str, _ModelsHandler]) -> None:
    base, _ = llm_gateway
    result = probe_profile("llm", {"api_key": "sk-wrong", "api_base": base})
    assert result.ok is False
    assert "rejected the key" in result.detail


def test_llm_probe_reports_an_unreachable_host() -> None:
    result = probe_profile(
        "llm", {"api_key": "k", "api_base": "http://127.0.0.1:9/v1"}, timeout=1.0
    )
    assert result.ok is False
    assert "cannot reach" in result.detail


def test_proxy_probe_checks_a_real_socket() -> None:
    server = HTTPServer(("127.0.0.1", 0), _ModelsHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        reachable = probe_profile("proxy", {"server": f"http://127.0.0.1:{port}"}, timeout=2.0)
        assert reachable.ok is True
        assert "accepted" in reachable.detail
    finally:
        server.shutdown()
        server.server_close()


def test_proxy_probe_reports_a_closed_port() -> None:
    result = probe_profile("proxy", {"server": "http://127.0.0.1:9"}, timeout=1.0)
    assert result.ok is False
    assert "cannot reach" in result.detail


def test_unknown_kind_does_not_pass() -> None:
    result = probe_profile("carrier-pigeon", {})
    assert result.ok is False
