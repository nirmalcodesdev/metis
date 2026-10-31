"""Unit tests for the Metis Out-of-Band (OOB) Callback Transport System.

Covers:
- Target classification (is_local_or_private_target, is_private_ip)
- Transport resolution (auto/local/interactsh precedence)
- Local transport behavior and backwards compatibility
- InteractshClient registration, URL generation, AES-CTR/CFB decryption, and polling
- Custom self-hosted server configuration via env/settings with zero code changes
- Disk hydration and persistence for both local routes and interactsh state
- Agent tool interfaces (configure_callback_endpoint, check_callback_hits)
"""

from __future__ import annotations

import base64
import json
import warnings
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

import pytest
import requests
from agents.tool_context import ToolContext
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from metis.config import CallbackSettings, Settings
from metis.tools.callbacks.interactsh import (
    CORRELATION_ID_LENGTH,
    InteractshClient,
)
from metis.tools.callbacks.tools import (
    check_callback_hits,
    clear_callbacks_state,
    configure_callback_endpoint,
    get_interactsh_client,
    hydrate_callbacks_from_disk,
    register_callback_route,
    set_callback_targets,
    stop_callback_server,
)
from metis.tools.callbacks.transport import (
    is_local_or_private_target,
    is_private_ip,
    resolve_transport_name,
)


if TYPE_CHECKING:
    from pathlib import Path


# ---------------------------------------------------------------------------
# 1. Target Classification Tests
# ---------------------------------------------------------------------------


def test_is_private_ip() -> None:
    assert is_private_ip("127.0.0.1") is True
    assert is_private_ip("10.0.0.1") is True
    assert is_private_ip("192.168.1.100") is True
    assert is_private_ip("172.16.5.2") is True
    assert is_private_ip("169.254.169.254") is True
    assert is_private_ip("::1") is True
    assert is_private_ip("8.8.8.8") is False
    assert is_private_ip("1.1.1.1") is False
    assert is_private_ip("not-an-ip") is False


def test_is_local_or_private_target() -> None:
    # Empty / None defaults to local
    assert is_local_or_private_target(None) is True
    assert is_local_or_private_target("") is True
    assert is_local_or_private_target([]) is True

    # Local hostnames and IPs
    assert is_local_or_private_target("http://localhost:8080") is True
    assert is_local_or_private_target("http://127.0.0.1:3000") is True
    assert is_local_or_private_target("http://0.0.0.0:8000") is True
    assert is_local_or_private_target("http://[::1]:8080") is True
    assert is_local_or_private_target("http://host.docker.internal:8080") is True
    assert is_local_or_private_target("http://app.local") is True
    assert is_local_or_private_target("http://service.localhost") is True
    assert is_local_or_private_target("http://192.168.1.50:9000") is True
    assert is_local_or_private_target("http://10.200.0.1") is True

    # Local files / paths / code reviews
    assert is_local_or_private_target("./src") is True
    assert is_local_or_private_target("/workspace/repo") is True
    assert is_local_or_private_target("E:\\Metis") is True
    assert is_local_or_private_target({"type": "local_code", "original": "./"}) is True

    # Remote targets
    assert is_local_or_private_target("https://example.com") is False
    assert is_local_or_private_target("https://login.insightly.com") is False
    assert is_local_or_private_target("http://8.8.8.8:8080") is False
    assert is_local_or_private_target([{"original": "https://example.com"}]) is False
    assert (
        is_local_or_private_target(
            [{"original": "http://127.0.0.1:8000"}, {"original": "https://example.com"}]
        )
        is False
    )
    assert (
        is_local_or_private_target(
            [{"original": "http://127.0.0.1:8000"}, {"original": "http://localhost:3000"}]
        )
        is True
    )


# ---------------------------------------------------------------------------
# 2. Transport Resolution Tests
# ---------------------------------------------------------------------------


def test_resolve_transport_name() -> None:
    # 1. Explicit caller request wins
    assert resolve_transport_name(requested="local") == "local"
    assert resolve_transport_name(requested="interactsh") == "interactsh"

    # 2. Configured settings win over target inspection
    cfg_local = Settings(callback=CallbackSettings(transport="local"))
    assert (
        resolve_transport_name(
            targets=[{"original": "https://example.com"}], settings=cfg_local
        )
        == "local"
    )

    cfg_remote = Settings(callback=CallbackSettings(transport="interactsh"))
    assert (
        resolve_transport_name(
            targets=[{"original": "http://127.0.0.1:8000"}], settings=cfg_remote
        )
        == "interactsh"
    )

    # 3. 'auto' mode resolves based on targets
    cfg_auto = Settings(callback=CallbackSettings(transport="auto"))
    # Local target -> local transport
    assert (
        resolve_transport_name(
            targets=[{"original": "http://localhost:3000"}], settings=cfg_auto
        )
        == "local"
    )
    # Remote target -> interactsh transport
    assert (
        resolve_transport_name(
            targets=[{"original": "https://example.com"}], settings=cfg_auto
        )
        == "interactsh"
    )
    # No targets -> local transport
    assert resolve_transport_name(targets=[], settings=cfg_auto) == "local"


# ---------------------------------------------------------------------------
# 3. Interactsh Client Unit Tests
# ---------------------------------------------------------------------------


def test_interactsh_client_keygen_and_registration() -> None:
    client = InteractshClient(
        server="custom.oast.me", domain="custom.oast.me", token="auth123"  # noqa: S106
    )
    assert len(client.correlation_id) == CORRELATION_ID_LENGTH
    assert len(client.secret_key) >= 16

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"message": "registration successful"}

    with patch("requests.post", return_value=mock_resp) as mock_post:
        assert client.register() is True
        assert client.registered is True
        assert client.active_server == "https://custom.oast.me"
        assert client.active_domain == "custom.oast.me"

        mock_post.assert_called_once()
        args, kwargs = mock_post.call_args
        assert args[0] == "https://custom.oast.me/register"
        assert kwargs["headers"]["Authorization"] == "auth123"
        req_json = kwargs["json"]
        assert req_json["correlation-id"] == client.correlation_id
        assert req_json["secret-key"] == client.secret_key
        assert "public-key" in req_json


def test_interactsh_client_fallback_candidate() -> None:
    client = InteractshClient(server="dead.oast.me,live.oast.me")

    def side_effect(url: str, **_kwargs: Any) -> MagicMock:
        if "dead.oast.me" in url:
            raise requests.ConnectionError("Connection refused")
        resp = MagicMock()
        resp.status_code = 200
        return resp

    with patch("requests.post", side_effect=side_effect):
        assert client.register() is True
        assert client.active_server == "https://live.oast.me"
        assert client.active_domain == "live.oast.me"


def test_interactsh_endpoint_generation() -> None:
    client = InteractshClient(server="test.oast.me")
    client.registered = True
    client.active_server = "https://test.oast.me"
    client.active_domain = "test.oast.me"

    endpoint = client.generate_endpoint(
        path="/blind-xxe.dtd",
        correlation_token="test-token-1",  # noqa: S106
    )
    assert endpoint["success"] is True
    assert endpoint["transport"] == "interactsh"
    assert endpoint["correlation_token"] == "test-token-1"  # noqa: S105
    assert endpoint["domain"].endswith(".test.oast.me")
    assert endpoint["endpoint_url"].startswith(f"https://{endpoint['domain']}/blind-xxe.dtd")
    assert (
        endpoint["tokenized_callback_url"]
        == f"https://test-token-1.{endpoint['domain']}/blind-xxe.dtd"
    )
    assert "docker_gateway_url" not in endpoint


def test_interactsh_client_poll_and_decrypt_ctr_and_cfb() -> None:
    client = InteractshClient(server="test.oast.me")
    client._ensure_keypair()
    assert client._private_key is not None
    client.registered = True
    client.active_server = "https://test.oast.me"
    client.active_domain = "test.oast.me"

    raw_aes_key = b"0123456789abcdef0123456789abcdef"  # 32 bytes AES-256

    pub = client._private_key.public_key()
    enc_aes_key = pub.encrypt(
        raw_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    enc_aes_key_b64 = base64.b64encode(enc_aes_key).decode("ascii")

    # Item 1: HTTP interaction encrypted with AES-CTR
    http_payload = {
        "protocol": "http",
        "full-id": f"tok1.{client.correlation_id}nonce.test.oast.me",
        "raw-request": (
            "GET /oob?token=tok1 HTTP/1.1\r\nHost: test\r\nUser-Agent: curl/7.68\r\n\r\n"
        ),
        "remote-address": "203.0.113.10",
        "timestamp": "2026-10-31 12:00:00 UTC",
    }
    iv1 = b"1234567890123456"
    cipher_ctr = Cipher(algorithms.AES(raw_aes_key), modes.CTR(iv1))
    enc1 = cipher_ctr.encryptor()
    ct1 = enc1.update(json.dumps(http_payload).encode("utf-8")) + enc1.finalize()
    b64_item1 = base64.b64encode(iv1 + ct1).decode("ascii")

    # Item 2: DNS interaction encrypted with AES-CFB
    dns_payload = {
        "protocol": "dns",
        "full-id": f"tok2.{client.correlation_id}nonce.test.oast.me",
        "q-type": "A",
        "raw-request": ";; QUESTION: tok2.test.oast.me IN A",
        "remote-address": "8.8.8.8",
        "timestamp": "2026-10-31 12:00:01 UTC",
    }
    iv2 = b"abcdefghijklmnop"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        cipher_cfb = Cipher(algorithms.AES(raw_aes_key), modes.CFB(iv2))
        enc2 = cipher_cfb.encryptor()
        ct2 = enc2.update(json.dumps(dns_payload).encode("utf-8")) + enc2.finalize()
    b64_item2 = base64.b64encode(iv2 + ct2).decode("ascii")

    mock_poll = MagicMock()
    mock_poll.status_code = 200
    mock_poll.json.return_value = {
        "aes_key": enc_aes_key_b64,
        "data": [b64_item1, b64_item2],
    }

    with patch("requests.get", return_value=mock_poll):
        hits = client.poll(timeout=2.0)
        assert len(hits) == 2
        http_hit = next(h for h in hits if h["protocol"] == "http")
        dns_hit = next(h for h in hits if h["protocol"] == "dns")

        assert http_hit["path"] == "/oob"
        assert http_hit["client_ip"] == "203.0.113.10"
        assert http_hit["headers"]["User-Agent"] == "curl/7.68"
        assert http_hit["transport"] == "interactsh"

        assert dns_hit["method"] == "DNS"
        assert dns_hit["client_ip"] == "8.8.8.8"
        assert dns_hit["headers"]["q-type"] == "A"

        # Subsequent poll with same items is deduplicated
        hits_repeat = client.poll(timeout=2.0)
        assert len(hits_repeat) == 0


def test_interactsh_client_state_export_and_hydration() -> None:
    client = InteractshClient(
        server="oast.live", domain="oast.live", token="tok123"  # noqa: S106
    )
    client._ensure_keypair()
    client.registered = True
    client.active_server = "https://oast.live"
    client.active_domain = "oast.live"

    exported = client.export_state()
    assert exported["registered"] is True
    assert exported["token"] == "tok123"  # noqa: S105
    assert exported["correlation_id"] == client.correlation_id
    assert exported["private_key_pem"] is not None

    client2 = InteractshClient()
    client2.hydrate_state(exported)
    assert client2.correlation_id == client.correlation_id
    assert client2.secret_key == client.secret_key
    assert client2.registered is True
    assert client2.active_server == "https://oast.live"
    assert client2.active_domain == "oast.live"
    assert client2.token == "tok123"  # noqa: S105
    assert client2._private_key is not None


# ---------------------------------------------------------------------------
# 4. Integrated Callback Server & Agent Tools Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_local_transport_backward_compatibility() -> None:
    clear_callbacks_state()
    await stop_callback_server()
    set_callback_targets([{"original": "http://127.0.0.1:8000"}])

    res = await register_callback_route(
        path="/test-local",
        response_body="HELLO_LOCAL",
        status_code=200,
        transport="local",
    )
    assert res["success"] is True
    assert res["transport"] == "local"
    assert "port" in res
    assert "docker_gateway_url" in res
    assert "tokenized_docker_gateway_url" in res
    assert "host.docker.internal" in res["docker_gateway_url"]
    assert res["endpoint_url"].startswith("http://127.0.0.1:")

    await stop_callback_server()


@pytest.mark.asyncio
async def test_remote_target_auto_selects_interactsh() -> None:
    clear_callbacks_state()
    await stop_callback_server()
    set_callback_targets([{"original": "https://bugbounty-target.com"}])

    client = get_interactsh_client()
    client.registered = True
    client.active_server = "https://oast.fun"
    client.active_domain = "oast.fun"

    res = await register_callback_route(
        path="/api/oob",
        correlation_token="corr-xyz",  # noqa: S106
    )
    assert res["success"] is True
    assert res["transport"] == "interactsh"
    assert "domain" in res
    assert "docker_gateway_url" not in res
    assert res["tokenized_callback_url"].startswith("https://corr-xyz.")

    clear_callbacks_state()


@pytest.mark.asyncio
async def test_configure_callback_endpoint_and_check_callback_hits_agent_tools() -> None:
    clear_callbacks_state()
    await stop_callback_server()
    set_callback_targets([{"original": "http://127.0.0.1"}])

    cfg_args = {"path": "/agent-probe", "response_body": "OK"}
    raw_cfg = await configure_callback_endpoint.on_invoke_tool(
        ToolContext(
            context={},
            tool_name="configure_callback_endpoint",
            tool_call_id="c-cfg",
            tool_arguments=json.dumps(cfg_args),
        ),
        json.dumps(cfg_args),
    )
    cfg = json.loads(raw_cfg)
    assert cfg["success"] is True
    assert cfg["transport"] == "local"

    # Simulate an incoming hit directly into _hits
    tok = cfg["correlation_token"]
    raw_hits_before = await check_callback_hits.on_invoke_tool(
        ToolContext(
            context={},
            tool_name="check_callback_hits",
            tool_call_id="c-chk1",
            tool_arguments=json.dumps({"token_filter": tok}),
        ),
        json.dumps({"token_filter": tok}),
    )
    assert json.loads(raw_hits_before)["hit_count"] == 0

    # Inject mock hit matching the token
    with patch(
        "metis.tools.callbacks.tools._poll_remote_hits_locked"
    ):
        mock_hit = {
            "id": "hit-mock1",
            "protocol": "http",
            "transport": "local",
            "method": "GET",
            "path": "/agent-probe",
            "query": f"token={tok}",
            "headers": {},
            "body": "",
            "client_ip": "127.0.0.1",
            "timestamp": "2026-10-31 12:00:00 UTC",
        }
        with patch("metis.tools.callbacks.tools._hits", [mock_hit]):
            raw_hits_after = await check_callback_hits.on_invoke_tool(
                ToolContext(
                    context={},
                    tool_name="check_callback_hits",
                    tool_call_id="c-chk2",
                    tool_arguments=json.dumps({"token_filter": tok}),
                ),
                json.dumps({"token_filter": tok}),
            )
            hits_after = json.loads(raw_hits_after)
            assert hits_after["success"] is True
            assert hits_after["hit_count"] == 1
            assert hits_after["verified_oob_interaction"] is True
            assert hits_after["hits"][0]["id"] == "hit-mock1"

    await stop_callback_server()


@pytest.mark.asyncio
async def test_disk_persistence_with_interactsh(tmp_path: Path) -> None:
    clear_callbacks_state()
    await stop_callback_server()

    # Hydrate pointing to tmp_path
    hydrate_callbacks_from_disk(tmp_path)

    # Configure a route with interactsh client state mocked
    client = get_interactsh_client()
    client._ensure_keypair()
    client.registered = True
    client.active_server = "https://custom.vps.com"
    client.active_domain = "custom.vps.com"

    res = await register_callback_route(
        path="/persist-test",
        correlation_token="token-persist",  # noqa: S106
        transport="interactsh",
    )
    assert res["success"] is True

    callbacks_file = tmp_path / "callbacks.json"
    assert callbacks_file.is_file()
    saved = json.loads(callbacks_file.read_text(encoding="utf-8"))
    assert "/persist-test" in saved["routes"]
    assert saved["interactsh"]["registered"] is True
    assert saved["interactsh"]["active_server"] == "https://custom.vps.com"

    # Clear memory and rehydrate from disk
    clear_callbacks_state()
    hydrate_callbacks_from_disk(tmp_path)

    hydrated_client = get_interactsh_client()
    assert hydrated_client.registered is True
    assert hydrated_client.active_server == "https://custom.vps.com"
    assert hydrated_client.correlation_id == client.correlation_id

    clear_callbacks_state()
