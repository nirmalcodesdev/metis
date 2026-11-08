"""Tests for Autonomous Authentication, PyPasser CAPTCHA solving, Mailbox access, and Quad-Principal Vault."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch
from typing import Any

import pytest
from agents.tool_context import ToolContext

import metis.config.loader as loader
from metis.config import load_settings
from metis.config.settings import MailboxSettings
from metis.tools.captcha.tools import solve_captcha
from metis.tools.email.tools import (
    _find_confirmation_url,
    _find_otp_code,
    _resolve_credentials,
    check_mailbox,
)
from metis.tools.principals.gateway import (
    HarvestedSession,
    register_quad_profiles,
    register_tri_profiles,
)
from metis.tools.principals.tools import (
    clear_principals,
    get_principal_record,
    refresh_principal_session,
    register_quad_profile_sessions,
    register_tri_profile_sessions,
)


@pytest.fixture(autouse=True)
def _reset_vault() -> Any:
    clear_principals()
    loader._cached = None
    yield
    clear_principals()
    loader._cached = None


def test_mailbox_settings_defaults() -> None:
    settings = load_settings()
    assert hasattr(settings, "mailbox")
    assert isinstance(settings.mailbox, MailboxSettings)
    assert settings.mailbox.imap_host == "imap.gmail.com"
    assert settings.mailbox.imap_port == 993
    assert settings.mailbox.poll_timeout == 60


def test_find_confirmation_url() -> None:
    # 1. URL with confirmation keyword
    body_with_link = (
        "Welcome to Metis! Please click the link below to activate your account:\n"
        "https://app.target.com/auth/verify?token=abc123xyz456\n"
        "If you did not request this, please ignore."
    )
    url = _find_confirmation_url(body_with_link)
    assert url == "https://app.target.com/auth/verify?token=abc123xyz456"

    # 2. Trailing punctuation stripped
    body_punct = "Confirm at https://target.com/confirm/account."
    assert _find_confirmation_url(body_punct) == "https://target.com/confirm/account"

    # 3. Fallback to generic URL when no keyword exists
    body_generic = "Visit our site at https://target.com/home for details."
    assert _find_confirmation_url(body_generic) == "https://target.com/home"

    # 4. No URL returns None
    assert _find_confirmation_url("No links in this text.") is None


def test_find_otp_code() -> None:
    # 1. Subject extraction
    assert _find_otp_code("Your account is ready", subject="Your verification code: 849201") == "849201"

    # 2. Contextual extraction in body
    assert _find_otp_code("Enter the following OTP code: 593021 to proceed.") == "593021"
    assert _find_otp_code("Your security PIN is: 1234") == "1234"

    # 3. Standalone 6-digit code
    assert _find_otp_code("Hello Alice,\n738192\nThanks!") == "738192"

    # 4. None when no digits match
    assert _find_otp_code("No numbers here.") is None


def test_resolve_credentials_per_principal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("METIS_MAIL_USER_A_EMAIL", "alice@corp.test")
    monkeypatch.setenv("METIS_MAIL_USER_A_PASSWORD", "secret_a")
    monkeypatch.setenv("METIS_MAIL_USER_B_EMAIL", "bob@corp.test")
    monkeypatch.setenv("METIS_MAIL_USER_B_PASSWORD", "secret_b")
    monkeypatch.setenv("METIS_MAIL_USER_C_EMAIL", "charlie_ato@corp.test")
    monkeypatch.setenv("METIS_MAIL_USER_C_PASSWORD", "secret_c")

    # Invalidate settings cache
    loader._cached = None

    creds_a = _resolve_credentials("user_a")
    assert creds_a is not None
    assert creds_a[0] == "alice@corp.test"
    assert creds_a[1] == "secret_a"

    creds_b = _resolve_credentials("user_b")
    assert creds_b is not None
    assert creds_b[0] == "bob@corp.test"
    assert creds_b[1] == "secret_b"

    creds_c = _resolve_credentials("user_c")
    assert creds_c is not None
    assert creds_c[0] == "charlie_ato@corp.test"
    assert creds_c[1] == "secret_c"


@pytest.mark.asyncio
async def test_check_mailbox_no_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("metis.tools.email.tools._resolve_credentials", lambda *a, **kw: None)
    args = {"principal": "user_a", "recipient_email": "", "timeout_seconds": 5}
    tctx: ToolContext[Any] = ToolContext(
        context={},
        tool_name="check_mailbox",
        tool_call_id="call-check-mailbox",
        tool_arguments=json.dumps(args),
    )
    res_raw = await check_mailbox.on_invoke_tool(tctx, json.dumps(args))
    res = json.loads(res_raw)
    assert res["success"] is False
    assert "No mailbox credentials configured for user_a" in res["error"]


@pytest.mark.asyncio
async def test_solve_captcha_v3_validation() -> None:
    args = {"target_url": "https://target.com/login", "captcha_type": "recaptcha_v3"}
    tctx: ToolContext[Any] = ToolContext(
        context={},
        tool_name="solve_captcha",
        tool_call_id="call-solve-captcha",
        tool_arguments=json.dumps(args),
    )
    res_raw = await solve_captcha.on_invoke_tool(tctx, json.dumps(args))
    res = json.loads(res_raw)
    assert res["success"] is False
    assert "requires either 'anchor_url'" in res["error"]


def test_register_quad_profiles_in_vault() -> None:
    sess_a = HarvestedSession(
        name="user_a",
        role="owner",
        cookies={"session_a": "tok_a"},
        auth_headers={"Authorization": "Bearer jwt_a"},
        owned_canaries=["id_101"],
    )
    sess_b = HarvestedSession(
        name="user_b",
        role="attacker",
        cookies={"session_b": "tok_b"},
        auth_headers={"Authorization": "Bearer jwt_b"},
        owned_canaries=["id_102"],
    )
    sess_c = HarvestedSession(
        name="user_c",
        role="ato_target",
        cookies={"session_c": "tok_c"},
        auth_headers={"Authorization": "Bearer jwt_c"},
        owned_canaries=["id_103"],
    )

    res = register_quad_profiles(sess_a, sess_b, sess_c, origin="https://target.com")
    assert res["success"] is True
    assert "user_a" in res["principals"]
    assert "user_b" in res["principals"]
    assert "user_c" in res["principals"]
    assert "unauth" in res["principals"]

    rec_a = get_principal_record("user_a")
    assert rec_a is not None
    assert rec_a["role"] == "owner"

    rec_b = get_principal_record("user_b")
    assert rec_b is not None
    assert rec_b["role"] == "attacker"

    rec_c = get_principal_record("user_c")
    assert rec_c is not None
    assert rec_c["role"] == "ato_target"


@pytest.mark.asyncio
async def test_register_quad_profile_sessions_tool() -> None:
    args = {
        "user_a_cookies": {"c_a": "1"},
        "user_a_auth_headers": {"Authorization": "Bearer tok_a"},
        "user_b_cookies": {"c_b": "2"},
        "user_c_cookies": {"c_c": "3"},
        "user_c_auth_headers": {"Authorization": "Bearer tok_c"},
        "origin": "https://app.target.com",
    }
    tctx: ToolContext[Any] = ToolContext(
        context={},
        tool_name="register_quad_profile_sessions",
        tool_call_id="call-quad-profile",
        tool_arguments=json.dumps(args),
    )
    raw_res = await register_quad_profile_sessions.on_invoke_tool(tctx, json.dumps(args))
    res = json.loads(raw_res)
    assert res["success"] is True
    assert "user_c" in res["principals"]
    rec_c = get_principal_record("user_c")
    assert rec_c is not None
    assert rec_c["cookies"] == {"c_c": "3"}


@pytest.mark.asyncio
async def test_refresh_principal_session_script_execution(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Register user_a
    sess_a = HarvestedSession(name="user_a", role="owner", cookies={"c": "old"}, auth_headers={"Authorization": "Bearer old"})
    sess_b = HarvestedSession(name="user_b", role="attacker")
    register_tri_profiles(sess_a, sess_b)

    # 2. Mock auth_refresh.py script
    fake_script = tmp_path / "auth_refresh.py"
    fake_script.write_text('{"success": true, "auth_headers": {"Authorization": "Bearer new_tok"}, "cookies": {"c": "new"}}')

    # Patch Path to point to fake_script
    with patch("metis.tools.principals.tools.Path") as mock_path:
        mock_instance = MagicMock()
        mock_instance.exists.return_value = True
        mock_instance.__str__.return_value = str(fake_script)
        mock_path.return_value = mock_instance

        with patch("metis.tools.principals.tools._ctx_client", new_callable=AsyncMock) as mock_ctx_client:
            mock_ctx_client.return_value = MagicMock()
            with patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
                proc_mock = MagicMock()
                proc_mock.returncode = 0
                proc_mock.communicate = AsyncMock(return_value=(b'{"success": true, "auth_headers": {"Authorization": "Bearer new_tok"}, "cookies": {"c": "new"}}', b""))
                mock_exec.return_value = proc_mock

                args = {"principal_name": "user_a"}
                tctx: ToolContext[Any] = ToolContext(
                    context={},
                    tool_name="refresh_principal_session",
                    tool_call_id="call-refresh",
                    tool_arguments=json.dumps(args),
                )
                raw_res = await refresh_principal_session.on_invoke_tool(tctx, json.dumps(args))
                res = json.loads(raw_res)
                assert res["success"] is True
                assert res["principal"] == "user_a"

                # Check updated record in vault
                rec_a = get_principal_record("user_a")
                assert rec_a is not None
                assert rec_a["auth_headers"] == {"Authorization": "Bearer new_tok"}
                assert rec_a["cookies"] == {"c": "new"}
