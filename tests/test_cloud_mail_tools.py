"""Unit and integration tests for Metis Cloud AgentMail tools."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Self

import pytest
from agents.tool_context import ToolContext

from metis.interface.cloud import http as cloud_http
from metis.tools.cloud_mail.tools import (
    _clean_domain,
    _extract_otp_and_link,
    poll_cloud_inbox,
    provision_cloud_inbox,
)
from metis.tools.principals import (
    clear_principal_reauth_locks,
    clear_principals,
    get_principal_reauth_lock,
    get_principal_record,
)
from metis.tools.principals.tools import add_principal


def _tctx(
    tool_name: str,
    args: dict[str, Any],
    context: dict[str, Any] | None = None,
) -> ToolContext[Any]:
    return ToolContext(
        context=context or {},
        tool_name=tool_name,
        tool_call_id="call-test-cloud-mail",
        tool_arguments=json.dumps(args),
    )


class FakeResponse:
    def __init__(self, status_code: int = 200, payload: Any = None, text: str = ""):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.text = text or json.dumps(self._payload)

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300

    def json(self) -> Any:
        return self._payload


def test_clean_domain() -> None:
    assert _clean_domain("https://autocode.epam.com/dashboard/index") == "autocode.epam.com"
    assert _clean_domain("http://target.com:8080/login") == "target.com"
    assert _clean_domain("sub.domain.org") == "sub.domain.org"
    assert _clean_domain("") == ""


def test_extract_otp_and_link() -> None:
    # Explicit detected_code
    otp, link = _extract_otp_and_link("Check your inbox", detected_code="123456")
    assert otp == "123456"
    assert link is None

    # Text containing OTP with context
    otp, link = _extract_otp_and_link("Your verification code is: 987654 to complete registration.")
    assert otp == "987654"

    # Text containing magic link
    text = (
        "Welcome! Click here to verify your account: "
        "https://autocode.epam.com/auth/verify?token=abc-123-xyz. Valid for 10 minutes."
    )
    otp, link = _extract_otp_and_link(text)
    assert link == "https://autocode.epam.com/auth/verify?token=abc-123-xyz"

    # Year numbers should not be mistaken for OTP
    otp, _ = _extract_otp_and_link("Copyright 2026 Example Corp. Your pin is 4455.")
    assert otp == "4455"


@pytest.mark.asyncio
async def test_provision_cloud_inbox_success(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_request(method: str, path: str, **_kwargs: Any) -> FakeResponse:
        if method == "GET" and path == "/domains":
            return FakeResponse(payload={"items": [{"id": "dom-uuid-1", "domain": "epam.com"}]})
        if method == "POST" and path == "/domains/dom-uuid-1/test-users/provision-inbox":
            return FakeResponse(payload={"address": "audit-1@security-mail.metis.ai"})
        if method == "POST" and path == "/domains/dom-uuid-1/test-users":
            return FakeResponse(payload={"id": "usr-uuid-2"})
        return FakeResponse(status_code=404)

    monkeypatch.setattr(cloud_http, "request", fake_request)

    args = {"target_domain": "autocode.epam.com"}
    raw_res = await provision_cloud_inbox.on_invoke_tool(
        _tctx("provision_cloud_inbox", args, {"target": "https://autocode.epam.com"}),
        json.dumps(args),
    )
    res = json.loads(raw_res)

    assert res["success"] is True
    assert res["email"] == "audit-1@security-mail.metis.ai"
    assert res["domain_id"] == "dom-uuid-1"
    assert res["user_id"] == "usr-uuid-2"


@pytest.mark.asyncio
async def test_provision_cloud_inbox_auto_registers_domain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    registered = False

    def fake_request(method: str, path: str, **_kwargs: Any) -> FakeResponse:
        nonlocal registered
        if method == "GET" and path == "/domains":
            return FakeResponse(payload={"items": []})
        if method == "POST" and path == "/domains":
            registered = True
            return FakeResponse(payload={"id": "dom-new-123", "domain": "target.org"})
        if method == "POST" and path == "/domains/dom-new-123/test-users/provision-inbox":
            return FakeResponse(payload={"address": "test@security-mail.metis.ai"})
        if method == "POST" and path == "/domains/dom-new-123/test-users":
            return FakeResponse(payload={"id": "user-new-456"})
        return FakeResponse(status_code=404)

    monkeypatch.setattr(cloud_http, "request", fake_request)

    args = {"target_domain": "target.org"}
    raw_res = await provision_cloud_inbox.on_invoke_tool(
        _tctx("provision_cloud_inbox", args),
        json.dumps(args),
    )
    res = json.loads(raw_res)

    assert res["success"] is True
    assert registered is True
    assert res["domain_id"] == "dom-new-123"
    assert res["user_id"] == "user-new-456"


@pytest.mark.asyncio
async def test_poll_cloud_inbox_success(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_request(method: str, path: str, **_kwargs: Any) -> FakeResponse:
        if method == "GET" and path == "/domains/dom-1/test-users/usr-1/inbox":
            return FakeResponse(
                payload={
                    "messages": [
                        {
                            "id": "msg-1",
                            "subject": "Your activation code",
                            "preview": "Code is 839201",
                            "from": "auth@target.com",
                            "detected_code": "839201",
                        }
                    ]
                }
            )
        if method == "GET" and path == "/domains/dom-1/test-users/usr-1/inbox/msg-1":
            return FakeResponse(
                payload={
                    "body": (
                        "Your single use code is 839201. "
                        "Or click https://target.com/auth/verify?token=tok123"
                    )
                }
            )
        return FakeResponse(status_code=404)

    monkeypatch.setattr(cloud_http, "request", fake_request)

    args = {
        "domain_id": "dom-1",
        "user_id": "usr-1",
        "timeout_seconds": 5,
    }
    raw_res = await poll_cloud_inbox.on_invoke_tool(
        _tctx("poll_cloud_inbox", args),
        json.dumps(args),
    )
    res = json.loads(raw_res)

    assert res["success"] is True
    assert res["otp_code"] == "839201"
    assert res["verification_link"] == "https://target.com/auth/verify?token=tok123"
    assert res["from"] == "auth@target.com"


@pytest.mark.asyncio
async def test_poll_cloud_inbox_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_request(method: str, path: str, **_kwargs: Any) -> FakeResponse:
        if method == "GET" and path == "/domains/dom-1/test-users/usr-1/inbox":
            return FakeResponse(payload={"messages": []})
        return FakeResponse(status_code=404)

    monkeypatch.setattr(cloud_http, "request", fake_request)

    args = {
        "domain_id": "dom-1",
        "user_id": "usr-1",
        "timeout_seconds": 1,
    }
    raw_res = await poll_cloud_inbox.on_invoke_tool(
        _tctx("poll_cloud_inbox", args),
        json.dumps(args),
    )
    res = json.loads(raw_res)

    assert res["success"] is False
    assert res["timeout"] is True
    assert "Gmail fallback" in res["error"]


@pytest.mark.asyncio
async def test_principal_reauth_lock() -> None:
    clear_principal_reauth_locks()

    lock_a1 = get_principal_reauth_lock("user_a")
    lock_a2 = get_principal_reauth_lock("USER_A")
    lock_b = get_principal_reauth_lock("user_b")

    # Same principal normalizes to the exact same lock instance
    assert lock_a1 is lock_a2
    # Different principal gets its own isolated lock
    assert lock_a1 is not lock_b

    clear_principal_reauth_locks()
    lock_a3 = get_principal_reauth_lock("user_a")
    assert lock_a3 is not lock_a1


@pytest.mark.asyncio
async def test_concurrent_reauth_serialization() -> None:
    clear_principals()
    add_principal(
        name="user_a",
        role="member",
        auth_headers={"Authorization": "Bearer initial_probe_key"},
    )

    reauth_count = 0

    async def simulate_worker(_worker_id: int) -> str:
        nonlocal reauth_count
        lock = get_principal_reauth_lock("user_a")
        async with lock:
            rec = get_principal_record("user_a") or {}
            current_tok = (rec.get("auth_headers") or {}).get("Authorization")
            if current_tok == "Bearer refreshed_probe_key":
                return current_tok
            # Simulate network latency during re-auth
            await asyncio.sleep(0.05)
            reauth_count += 1
            add_principal(
                name="user_a",
                auth_headers={"Authorization": "Bearer refreshed_probe_key"},
            )
            return "Bearer refreshed_probe_key"

    # Launch 5 workers in parallel simulating 5 concurrent subagents getting 401
    results = await asyncio.gather(*(simulate_worker(i) for i in range(5)))

    assert all(r == "Bearer refreshed_probe_key" for r in results)
    assert reauth_count == 1


@pytest.mark.asyncio
async def test_mailtm_provision_and_poll_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Force Metis Cloud request to fail (simulating local/unauthenticated CLI scan)
    def fake_cloud_request(*_args: Any, **_kwargs: Any) -> FakeResponse:
        return FakeResponse(status_code=401, text="Unauthorized")

    monkeypatch.setattr(cloud_http, "request", fake_cloud_request)

    class MockHttpxResponse:
        def __init__(self, status_code: int, data: Any):
            self.status_code = status_code
            self._data = data

        def json(self) -> Any:
            return self._data

    class MockAsyncClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *args: object) -> None:
            pass

        async def get(self, url: str, **_kwargs: Any) -> MockHttpxResponse:
            if "api.mail.tm/domains" in url:
                return MockHttpxResponse(
                    200,
                    {"hydra:member": [{"domain": "testmail.com", "isActive": True}]},
                )
            if "api.mail.tm/messages/" in url:
                return MockHttpxResponse(200, {
                    "text": "Your verification code is: 456789. Link: https://target.com/verify?token=tok99",
                })
            if "api.mail.tm/messages" in url:
                return MockHttpxResponse(200, {
                    "hydra:member": [{
                        "id": "msg_uuid_123",
                        "subject": "Target Signup Code",
                        "from": {"address": "no-reply@target.com"},
                        "intro": "Your code is 456789",
                    }],
                })
            return MockHttpxResponse(404, {})

        async def post(self, url: str, **_kwargs: Any) -> MockHttpxResponse:
            if "api.mail.tm/accounts" in url:
                return MockHttpxResponse(201, {"id": "acc_uuid_456"})
            if "api.mail.tm/token" in url:
                return MockHttpxResponse(200, {"token": "jwt_tok_789"})
            return MockHttpxResponse(404, {})

    monkeypatch.setattr("httpx.AsyncClient", MockAsyncClient)

    # 2. Invoke provision_cloud_inbox -> should automatically fall back to Mail.tm
    prov_raw = await provision_cloud_inbox.on_invoke_tool(
        _tctx("provision_cloud_inbox", {"target_domain": "target.com"}),
        json.dumps({"target_domain": "target.com"}),
    )
    prov_res = json.loads(prov_raw)
    assert prov_res["success"] is True
    assert prov_res["domain_id"] == "mailtm"
    assert "testmail.com" in prov_res["email"]
    assert prov_res["user_id"] == "acc_uuid_456"
    assert "Mail.tm" in prov_res["provider"]

    # 3. Invoke poll_cloud_inbox with domain_id="mailtm"
    poll_raw = await poll_cloud_inbox.on_invoke_tool(
        _tctx("poll_cloud_inbox", {"domain_id": "mailtm", "user_id": "acc_uuid_456"}),
        json.dumps({"domain_id": "mailtm", "user_id": "acc_uuid_456"}),
    )
    poll_res = json.loads(poll_raw)
    assert poll_res["success"] is True
    assert poll_res["email_received"] is True
    assert poll_res["otp_code"] == "456789"
    assert poll_res["verification_link"] == "https://target.com/verify?token=tok99"
