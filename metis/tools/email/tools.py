"""Mailbox access and verification extraction tool.

Allows autonomous agents (especially the Tier-1 Authentication & ATO Coordinator)
to read incoming verification emails, extract activation/confirmation links,
and retrieve one-time passwords (OTP/PIN codes) during automated account signup,
email verification, and password reset testing across three isolated accounts:
user_a, user_b, and user_c.
"""

from __future__ import annotations

import asyncio
import email
from email.header import decode_header
import imaplib
import json
import logging
import re
import time
from typing import Any, Literal
from urllib.parse import urlparse

from agents import RunContextWrapper, function_tool

from metis.config import load_settings


logger = logging.getLogger(__name__)

# Common regex patterns for verification links and OTP codes
_URL_REGEX = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_CONFIRM_KEYWORD_REGEX = re.compile(
    r"(?:confirm|verify|token|activate|register|signup|reset|magic|auth|password)",
    re.IGNORECASE,
)
_OTP_CODE_REGEX = re.compile(r"\b(\d{4,8})\b")
_OTP_CONTEXT_REGEX = re.compile(
    r"(?:code|verification|otp|pin|is|password|passcode)[:\s]+(\d{4,8})\b",
    re.IGNORECASE,
)


def _decode_header_str(header_value: str | None) -> str:
    """Safely decode MIME encoded header strings."""
    if not header_value:
        return ""
    decoded_fragments: list[str] = []
    try:
        for part, encoding in decode_header(header_value):
            if isinstance(part, bytes):
                decoded_fragments.append(part.decode(encoding or "utf-8", errors="replace"))
            else:
                decoded_fragments.append(str(part))
    except Exception:
        return str(header_value)
    return "".join(decoded_fragments)


def _extract_body_text(msg: email.message.Message) -> str:
    """Extract plain text and HTML content from an email message object."""
    body_parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition") or "")
            if "attachment" in content_disposition:
                continue
            if content_type in ("text/plain", "text/html"):
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    body_parts.append(payload.decode(charset, errors="replace"))
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            charset = msg.get_content_charset() or "utf-8"
            body_parts.append(payload.decode(charset, errors="replace"))
    return "\n".join(body_parts)


def _find_confirmation_url(body: str) -> str | None:
    """Extract the most likely verification, activation, or confirmation URL from body text."""
    urls = _URL_REGEX.findall(body)
    if not urls:
        return None

    # Clean trailing punctuation from URLs (e.g. '.', ')', ']')
    cleaned_urls: list[str] = []
    for u in urls:
        clean = u.rstrip(".,;)>]")
        if clean:
            cleaned_urls.append(clean)

    # 1. Prioritize URLs containing confirmation/verification keywords
    for u in cleaned_urls:
        parsed = urlparse(u)
        path_and_query = f"{parsed.path}?{parsed.query}"
        if _CONFIRM_KEYWORD_REGEX.search(path_and_query):
            return u

    # 2. Return first valid HTTP(S) URL if no keyword matches
    return cleaned_urls[0] if cleaned_urls else None


def _find_otp_code(body: str, subject: str = "") -> str | None:
    """Extract OTP / PIN verification code from body or subject."""
    # 1. Search in subject first (often e.g. "Your verification code: 123456")
    if subject:
        match_ctx = _OTP_CONTEXT_REGEX.search(subject)
        if match_ctx:
            return match_ctx.group(1)

    # 2. Search near context words in body
    match_ctx = _OTP_CONTEXT_REGEX.search(body)
    if match_ctx:
        return match_ctx.group(1)

    # 3. Search standalone 6-digit codes (most common 2FA length)
    six_digit = re.findall(r"\b(\d{6})\b", body)
    if six_digit:
        return six_digit[0]

    # 4. Fallback to any 4-8 digit numeric code
    all_codes = _OTP_CODE_REGEX.findall(body)
    if all_codes:
        return all_codes[0]

    return None


def _resolve_credentials(
    principal: str, explicit_email: str = ""
) -> tuple[str, str, str, int] | None:
    """Resolve IMAP host, port, username, and password for the requested principal.

    Checks:
    1. Dedicated settings for user_a, user_b, or user_c.
    2. Generic fallback settings (METIS_IMAP_USER / METIS_IMAP_PASSWORD).
    """
    settings = load_settings()
    mbox = settings.mailbox

    norm_principal = principal.strip().lower()

    email_addr: str | None = None
    password: str | None = None
    host: str | None = None
    port: int | None = None

    if norm_principal == "user_a":
        email_addr = mbox.user_a_email or explicit_email or mbox.imap_user
        password = mbox.user_a_password or mbox.imap_password
        host = mbox.user_a_host or mbox.imap_host
        port = mbox.user_a_port or mbox.imap_port
    elif norm_principal == "user_b":
        email_addr = mbox.user_b_email or explicit_email or mbox.imap_user
        password = mbox.user_b_password or mbox.imap_password
        host = mbox.user_b_host or mbox.imap_host
        port = mbox.user_b_port or mbox.imap_port
    elif norm_principal == "user_c":
        email_addr = mbox.user_c_email or explicit_email or mbox.imap_user
        password = mbox.user_c_password or mbox.imap_password
        host = mbox.user_c_host or mbox.imap_host
        port = mbox.user_c_port or mbox.imap_port
    else:
        email_addr = explicit_email or mbox.imap_user
        password = mbox.imap_password
        host = mbox.imap_host
        port = mbox.imap_port

    if not email_addr or not password or not host:
        return None

    return email_addr, password, host, port or 993


def _fetch_matching_email_sync(
    email_addr: str,
    password: str,
    host: str,
    port: int,
    filter_recipient: str = "",
    subject_filter: str = "",
    timeout_seconds: int = 60,
) -> dict[str, Any]:
    """Synchronous polling loop for fetching incoming email via IMAP."""
    clean_password = password.strip().replace(" ", "")
    start_time = time.monotonic()
    last_error: str | None = None

    while (time.monotonic() - start_time) < timeout_seconds:
        mail: imaplib.IMAP4_SSL | None = None
        try:
            mail = imaplib.IMAP4_SSL(host, port)
            mail.login(email_addr, clean_password)
            mail.select("INBOX", readonly=True)

            # Search unseen or recent messages
            status, data = mail.search(None, "ALL")
            if status == "OK" and data and data[0]:
                msg_ids = data[0].split()
                # Inspect messages in reverse order (newest first)
                for msg_id in reversed(msg_ids[-15:]):
                    fetch_status, msg_data = mail.fetch(msg_id, "(RFC822)")
                    if fetch_status != "OK" or not msg_data or not msg_data[0]:
                        continue
                    raw_email = msg_data[0][1]
                    if not isinstance(raw_email, bytes):
                        continue
                    parsed_msg = email.message_from_bytes(raw_email)

                    to_header = _decode_header_str(parsed_msg.get("To"))
                    delivered_to = _decode_header_str(parsed_msg.get("Delivered-To"))
                    subject = _decode_header_str(parsed_msg.get("Subject"))
                    from_header = _decode_header_str(parsed_msg.get("From"))

                    # Check recipient filter if provided
                    if filter_recipient:
                        recip_target = filter_recipient.lower()
                        if (
                            recip_target not in to_header.lower()
                            and recip_target not in delivered_to.lower()
                        ):
                            continue

                    # Check subject filter if provided
                    if subject_filter:
                        if subject_filter.lower() not in subject.lower():
                            continue

                    # Found matching message! Extract body, URL, and OTP
                    body_text = _extract_body_text(parsed_msg)
                    confirm_url = _find_confirmation_url(body_text)
                    otp_code = _find_otp_code(body_text, subject=subject)

                    return {
                        "success": True,
                        "email_found": True,
                        "recipient": filter_recipient or to_header or email_addr,
                        "subject": subject,
                        "from": from_header,
                        "confirmation_url": confirm_url,
                        "otp_code": otp_code,
                        "body_snippet": body_text[:600].strip(),
                    }

        except Exception as exc:  # noqa: BLE001
            last_error = str(exc)
            logger.debug("IMAP poll attempt error: %s", exc)
        finally:
            if mail:
                try:
                    mail.close()
                    mail.logout()
                except Exception:
                    pass

        # Brief pause between polling attempts
        time.sleep(3)

    return {
        "success": False,
        "email_found": False,
        "error": (
            f"No matching email arrived within {timeout_seconds}s for recipient "
            f"'{filter_recipient or email_addr}' (filter='{subject_filter}'). "
            f"Last IMAP error: {last_error or 'None'}"
        ),
    }


@function_tool(timeout=150, strict_mode=False)
async def check_mailbox(
    ctx: RunContextWrapper,
    principal: Literal["user_a", "user_b", "user_c"] = "user_a",
    recipient_email: str = "",
    subject_filter: str = "",
    timeout_seconds: int = 60,
) -> str:
    """Poll the configured IMAP/Gmail mailbox for verification emails, confirmation links, or OTP codes.

    Designed for autonomous account onboarding and password reset testing. Routes automatically
    to the designated mailbox for ``user_a``, ``user_b``, or ``user_c`` based on configured
    environment variables (e.g. ``METIS_MAIL_USER_A_EMAIL``, ``METIS_MAIL_USER_B_EMAIL``,
    ``METIS_MAIL_USER_C_EMAIL``, or generic ``METIS_IMAP_USER``).

    Args:
        ctx: SDK run context.
        principal: Which principal's mailbox to inspect ('user_a', 'user_b', or 'user_c').
        recipient_email: Optional explicit email address to filter for in To/Delivered-To headers.
        subject_filter: Optional substring filter for the email subject (e.g. 'verify', 'confirm', 'code', 'reset').
        timeout_seconds: Maximum seconds to poll the inbox for incoming mail (default: 60).

    Returns:
        JSON string containing email_found status, confirmation_url, otp_code, subject, and body snippet.
    """
    del ctx  # Unused by IMAP lookup
    creds = _resolve_credentials(principal=principal, explicit_email=recipient_email)
    if creds is None:
        p_upper = principal.upper()
        return json.dumps(
            {
                "success": False,
                "email_found": False,
                "error": (
                    f"No mailbox credentials configured for {principal}. "
                    f"Please configure environment variables: METIS_MAIL_{p_upper}_EMAIL and "
                    f"METIS_MAIL_{p_upper}_PASSWORD (or METIS_IMAP_USER and METIS_IMAP_PASSWORD)."
                ),
            }
        )

    email_addr, password, host, port = creds
    effective_timeout = max(5, min(int(timeout_seconds), 180))

    result = await asyncio.to_thread(
        _fetch_matching_email_sync,
        email_addr=email_addr,
        password=password,
        host=host,
        port=port,
        filter_recipient=recipient_email,
        subject_filter=subject_filter,
        timeout_seconds=effective_timeout,
    )
    return json.dumps(result, indent=2)
