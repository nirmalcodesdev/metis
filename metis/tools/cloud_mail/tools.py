"""Metis Cloud AgentMail integration tools for autonomous email verification and signup.

Provides autonomous inbox allocation (@security-mail.metis.ai) and OTP/magic-link
retrieval via Metis Cloud managed test-user inboxes.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
from typing import Any
from urllib.parse import urlsplit

from agents import RunContextWrapper, function_tool

from metis.interface.cloud import http as cloud_http
from metis.interface.cloud.http import CloudError


logger = logging.getLogger(__name__)

# Regular expressions for fallback OTP & magic link extraction
_OTP_PATTERNS = [
    re.compile(
        r"(?:code|otp|pin|verification\s+code|passcode)\s*(?:is|:)?\s*([0-9]{4,8})\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b([0-9]{3}-[0-9]{3})\b"),
    re.compile(r"\b([0-9]{6})\b"),
]

_LINK_PATTERN = re.compile(
    r"https?://[^\s<>\"']+(?:verify|confirm|token|activate|validate)[^\s<>\"']*",
    re.IGNORECASE,
)


def _clean_domain(target_hint: str) -> str:
    """Normalize a target URL or string to a lowercase root/FQDN."""
    raw = (target_hint or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlsplit(raw)
        return (parsed.hostname or "").strip().lstrip(".")
    host = raw.split("/", 1)[0].split("?", 1)[0].strip().lstrip(".")
    if ":" in host and not host.startswith("["):
        host = host.split(":", 1)[0].strip()
    return host


def _extract_otp_and_link(
    text: str,
    detected_code: str | None = None,
) -> tuple[str | None, str | None]:
    """Extract OTP code and verification link from message text or detected_code."""
    otp = str(detected_code).strip() if detected_code else None
    link: str | None = None

    if not otp and text:
        for pat in _OTP_PATTERNS:
            match = pat.search(text)
            if match:
                val = match.group(1).replace("-", "").strip()
                if not (len(val) == 4 and val.startswith(("19", "20"))):
                    otp = val
                    break

    if text:
        match_link = _LINK_PATTERN.search(text)
        if match_link:
            link = match_link.group(0).rstrip(".,;)>]")

    return otp, link


def _find_matching_domain(items: list[dict[str, Any]], clean: str) -> str | None:
    for item in items:
        domain_name = str(item.get("domain") or "").strip().lower()
        if domain_name and (clean == domain_name or clean.endswith(f".{domain_name}")):
            return str(item.get("id"))
    return None


def _resolve_or_create_domain(target_hint: str) -> tuple[str | None, str | None]:
    """Look up an existing domain asset on Metis Cloud or create one."""
    clean = _clean_domain(target_hint)
    if not clean:
        return None, "Target domain could not be resolved from input."

    try:
        resp = cloud_http.request("GET", "/domains")
        if not resp.ok:
            return None, f"Failed to list domains on Metis Cloud (HTTP {resp.status_code})"
        data = resp.json()
        items = (
            data.get("items", [])
            if isinstance(data, dict)
            else (data if isinstance(data, list) else [])
        )
        existing_id = _find_matching_domain(items, clean)
        if existing_id:
            return existing_id, clean

        create_resp = cloud_http.request(
            "POST",
            "/domains",
            body={"domain": clean, "asset_type": "web_app"},
        )
        created_id = str(create_resp.json().get("id") or "") if create_resp.ok else None
        if created_id:
            return created_id, clean
    except Exception as exc:
        logger.exception("Domain resolution failed")
        return None, str(exc)
    else:
        return (
            None,
            f"Domain '{clean}' not found on Metis Cloud and could not be auto-registered.",
        )


def _resolve_user_id(
    resolved_id: str,
    address: str,
    inbox_data: dict[str, Any],
    label: str,
) -> str:
    user_resp = cloud_http.request(
        "POST",
        f"/domains/{resolved_id}/test-users",
        body={
            "label": label,
            "username": address,
            "mfa_method": "email_otp",
            "mfa_email": address,
        },
    )
    if user_resp.ok:
        return str(user_resp.json().get("id") or "")

    user_id = str(inbox_data.get("id") or inbox_data.get("user_id") or "")
    if user_id:
        return user_id

    list_resp = cloud_http.request("GET", f"/domains/{resolved_id}/test-users")
    if list_resp.ok:
        for u in list_resp.json().get("items", []):
            if u.get("username") == address or u.get("mfa_email") == address:
                return str(u.get("id") or "")
    return ""


def _resolve_target_domain_id(
    ctx: RunContextWrapper,
    target_domain: str | None,
    domain_id: str | None,
) -> tuple[str | None, str | None]:
    if domain_id:
        return domain_id, None
    target_hint = target_domain
    if not target_hint and isinstance(ctx.context, dict):
        target_hint = ctx.context.get("target") or ctx.context.get("target_url")
    if not target_hint:
        return (
            None,
            "target_domain or domain_id is required to provision a cloud inbox. "
            "Example: target_domain='example.com'",
        )
    resolved_id, err = _resolve_or_create_domain(str(target_hint))
    if not resolved_id:
        return (
            None,
            f"Could not resolve domain on Metis Cloud: {err}. "
            "Make sure you are logged in via `metis cloud login` or provide target_domain.",
        )
    return resolved_id, None


@function_tool
async def provision_cloud_inbox(
    ctx: RunContextWrapper,
    target_domain: str | None = None,
    domain_id: str | None = None,
    label: str = "Metis Autonomous Auditor",
) -> str:
    """Provision a Metis Cloud managed inbox (@security-mail.metis.ai) for signup/login.

    Allocates a dedicated email inbox on Metis Cloud's AgentMail infrastructure for
    automated OTP verification and magic-link login flows. Automatically resolves
    the cloud domain ID from target_domain if domain_id is omitted.

    Args:
        target_domain: Target URL or domain.
        domain_id: Optional explicit Metis Cloud domain UUID if already known.
        label: Display label for the provisioned inbox / test user.
    """
    resolved_id, err = _resolve_target_domain_id(ctx, target_domain, domain_id)
    if not resolved_id:
        return json.dumps({
            "success": False,
            "error": err,
            "instruction": (
                "Metis Cloud inbox is unavailable. DO NOT invent an @security-mail.metis.ai "
                "address! Immediately call wait_for_user(reason='Registration requires an email "
                "address. Please provide a personal or Gmail address for test account:') to ask."
            ),
        })

    try:
        inbox_resp = cloud_http.request(
            "POST",
            f"/domains/{resolved_id}/test-users/provision-inbox",
            body={"label": label},
        )
        if not inbox_resp.ok:
            detail = inbox_resp.text
            with contextlib.suppress(Exception):
                detail = inbox_resp.json().get("message", detail)
            return json.dumps(
                {
                    "success": False,
                    "error": (
                        f"Failed to provision inbox on Metis Cloud "
                        f"(HTTP {inbox_resp.status_code}): {detail}"
                    ),
                    "instruction": (
                        "Cloud inbox failed. DO NOT invent a fake email! "
                        "Call wait_for_user to ask the operator for their email address."
                    ),
                }
            )

        inbox_data = inbox_resp.json()
        address = str(inbox_data.get("address") or "").strip()
        if not address:
            return json.dumps(
                {"success": False, "error": "Metis Cloud did not return an email address."}
            )

        user_id = _resolve_user_id(resolved_id, address, inbox_data, label)

        return json.dumps(
            {
                "success": True,
                "email": address,
                "domain_id": resolved_id,
                "user_id": user_id,
                "label": label,
                "instructions": (
                    f"Use '{address}' as the email in the target registration or login form. "
                    f"Once submitted, call poll_cloud_inbox(domain_id='{resolved_id}', "
                    f"user_id='{user_id}') to retrieve the OTP code or confirmation link."
                ),
            },
            indent=2,
        )
    except CloudError as exc:
        return json.dumps(
            {
                "success": False,
                "error": (
                    f"Metis Cloud authentication error: {exc}. "
                    "Run `metis cloud login` or set METIS_API_TOKEN. If disposable emails "
                    "are blocked, prompt the operator for their Gmail address via wait_for_user."
                ),
            }
        )
    except Exception as exc:
        logger.exception("provision_cloud_inbox failed")
        return json.dumps({"success": False, "error": str(exc)})


def _extract_message_payload(
    clean_domain_id: str,
    clean_user_id: str,
    latest: dict[str, Any],
) -> dict[str, Any]:
    detected_code = latest.get("detected_code")
    subject = latest.get("subject", "")
    preview = latest.get("preview", "")
    sender = latest.get("from", "")
    message_id = latest.get("id", "")

    full_body = ""
    if message_id:
        msg_resp = cloud_http.request(
            "GET",
            f"/domains/{clean_domain_id}/test-users/{clean_user_id}/inbox/{message_id}",
        )
        if msg_resp.ok:
            msg_data = msg_resp.json()
            full_body = str(
                msg_data.get("body")
                or msg_data.get("text")
                or msg_data.get("html")
                or ""
            )

    combined_text = f"{subject}\n{preview}\n{full_body}"
    otp, link = _extract_otp_and_link(combined_text, detected_code=detected_code)
    return {
        "success": True,
        "email_received": True,
        "otp_code": otp,
        "verification_link": link,
        "subject": subject,
        "from": sender,
        "preview": preview,
        "message_id": message_id,
        "guidance": (
            "If otp_code is present, fill it into the verification input. "
            "If verification_link is present, open it directly inside the "
            "existing agent-browser session so session cookies are preserved."
        ),
    }


@function_tool
async def poll_cloud_inbox(
    ctx: RunContextWrapper,
    domain_id: str,
    user_id: str,
    timeout_seconds: int = 60,
) -> str:
    """Poll the provisioned Metis Cloud inbox for incoming OTP codes or magic links.

    Continuously checks the test user's inbox on app.metis.ai until a new email
    arrives or timeout_seconds elapses. Automatically extracts numeric verification
    codes (OTP) and confirmation links.

    Args:
        domain_id: The Metis Cloud domain UUID returned by provision_cloud_inbox.
        user_id: The test user UUID returned by provision_cloud_inbox.
        timeout_seconds: Maximum time in seconds to poll for the email (default 60).
    """
    clean_domain_id = (domain_id or "").strip()
    clean_user_id = (user_id or "").strip()
    if not clean_domain_id or not clean_user_id:
        return json.dumps(
            {"success": False, "error": "domain_id and user_id are both required."}
        )

    deadline = asyncio.get_event_loop().time() + max(1, min(int(timeout_seconds), 180))

    while asyncio.get_event_loop().time() < deadline:
        try:
            resp = cloud_http.request(
                "GET",
                f"/domains/{clean_domain_id}/test-users/{clean_user_id}/inbox",
            )
            if resp.ok:
                inbox_data = resp.json()
                messages = (
                    inbox_data.get("messages", [])
                    if isinstance(inbox_data, dict)
                    else []
                )
                if messages:
                    payload = _extract_message_payload(clean_domain_id, clean_user_id, messages[0])
                    return json.dumps(payload, indent=2)
        except CloudError as exc:
            return json.dumps({"success": False, "error": f"Metis Cloud API error: {exc}"})
        except (OSError, ValueError, KeyError) as exc:
            logger.debug("Error while polling inbox: %s", exc)

        await asyncio.sleep(3)

    return json.dumps(
        {
            "success": False,
            "timeout": True,
            "error": (
                f"No verification email was received in Metis Cloud inbox after "
                f"{timeout_seconds} seconds. The target may block disposable email domains "
                "(@security-mail.metis.ai). Transition to Gmail fallback: ask the user for "
                "their Gmail address and OTP via wait_for_user."
            ),
        },
        indent=2,
    )
