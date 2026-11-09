"""Anti-bot detection engine identifying bot protection barriers and challenge stubs."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class AntibotDetectionResult:
    """Result of analyzing an HTTP response for anti-bot barriers."""

    detected: bool
    provider: str  # "kasada", "cloudflare", "datadome", "akamai", "perimeterx", "aws_waf", "generic_stub", "none"
    confidence: float  # 0.0 to 1.0
    reason: str
    status_code: int
    challenge_type: str  # "js_pow", "captcha", "cookie_verification", "waf_block", "none"
    recommended_action: str  # "harvest_antibot_clearance", "wait_for_user", "rotate_ip", "none"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_HTML_LINK_RE = re.compile(
    r"<a\s+(?:[^>]*?\s+)?href=[\"'](?![#;]|javascript:)([^\"']+)[\"']",
    re.IGNORECASE,
)
_HTML_SCRIPT_RE = re.compile(r"<script[\s>]", re.IGNORECASE)


def detect_antibot_barrier(  # noqa: PLR0911
    status_code: int,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    cookies: dict[str, str] | None = None,
) -> AntibotDetectionResult:
    """Analyze response status, headers, body, and cookies to identify anti-bot systems.

    Detects Kasada, Cloudflare Turnstile/IUAM, DataDome, Akamai Bot Manager,
    PerimeterX (HUMAN), AWS WAF Captcha/Challenge, and generic empty challenge stubs.
    """
    h_lower = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    c_lower = {str(k).lower(): str(v) for k, v in (cookies or {}).items()}
    raw_body = body or ""
    body_lower = raw_body.lower()

    # 1. Kasada Detection (detecting kpsdk headers, kp_uidz cookies, or ips.js script)
    kasada_headers = [k for k in h_lower if "x-kpsdk-" in k]
    if (
        kasada_headers
        or "kp_uidz" in c_lower
        or "/ips.js" in body_lower
        or "kpsdk" in body_lower
        or "window.khost" in body_lower
    ):
        is_blocked = status_code in (403, 429) or (
            "/ips.js" in body_lower and len(raw_body) < 10000
        )
        return AntibotDetectionResult(
            detected=True,
            provider="kasada",
            confidence=0.99 if kasada_headers or "kp_uidz" in c_lower else 0.90,
            reason="Kasada anti-bot challenge/telemetry detected (KPSDK headers or script)",
            status_code=status_code,
            challenge_type="js_pow",
            recommended_action="harvest_antibot_clearance" if is_blocked else "none",
        )

    # 2. Cloudflare Turnstile / Under Attack Mode / Bot Management
    cf_mitigated = h_lower.get("cf-mitigated") == "challenge"
    has_cf_clearance = "cf_clearance" in c_lower
    if (
        cf_mitigated
        or "challenges.cloudflare.com" in body_lower
        or "cf-browser-verification" in body_lower
        or ("just a moment..." in body_lower and "cloudflare" in body_lower)
        or (
            "turnstile" in body_lower
            and ("cfturnstile" in body_lower or "cf-turnstile" in body_lower)
        )
    ):
        return AntibotDetectionResult(
            detected=True,
            provider="cloudflare",
            confidence=0.98,
            reason="Cloudflare bot challenge or Turnstile verification active",
            status_code=status_code,
            challenge_type="js_pow" if "turnstile" in body_lower else "captcha",
            recommended_action=(
                "harvest_antibot_clearance"
                if not has_cf_clearance or status_code in (403, 503)
                else "none"
            ),
        )

    # 3. DataDome (detecting x-datadome headers, datadome cookie, or captcha-delivery)
    if (
        "x-datadome" in h_lower
        or "datadome" in c_lower
        or "geo.captcha-delivery.com" in body_lower
        or "datadome.co" in body_lower
    ):
        is_blocked = status_code in (403, 429) or "geo.captcha-delivery.com" in body_lower
        return AntibotDetectionResult(
            detected=True,
            provider="datadome",
            confidence=0.98,
            reason="DataDome bot protection detected",
            status_code=status_code,
            challenge_type="captcha" if "captcha" in body_lower else "js_pow",
            recommended_action="harvest_antibot_clearance" if is_blocked else "none",
        )

    # 4. Akamai Bot Manager (detecting _abck, bm_sz cookies, or access denied reference)
    if "_abck" in c_lower or "bm_sz" in c_lower or "ak_bmsc" in c_lower:
        abck = c_lower.get("_abck", "")
        is_invalid = "~-1~" in abck or ("~0~" not in abck and len(abck) > 10)
        is_denied = "access denied" in body_lower and "reference #" in body_lower
        if is_invalid or is_denied or status_code == 403:
            return AntibotDetectionResult(
                detected=True,
                provider="akamai",
                confidence=0.95,
                reason="Akamai Bot Manager sensor barrier active (unverified _abck or access denied)",
                status_code=status_code,
                challenge_type="js_pow",
                recommended_action="harvest_antibot_clearance",
            )

    # 5. PerimeterX / HUMAN Security (detecting _px3 cookies or px-cdn scripts)
    if (
        "_px3" in c_lower
        or "_pxde" in c_lower
        or "client.perimeterx.net" in body_lower
        or "captcha.px-cdn.net" in body_lower
        or "humansecurity.com" in body_lower
    ):
        is_blocked = status_code == 403 or "captcha.px-cdn.net" in body_lower
        return AntibotDetectionResult(
            detected=True,
            provider="perimeterx",
            confidence=0.95,
            reason="PerimeterX / HUMAN Security challenge detected",
            status_code=status_code,
            challenge_type="captcha" if "captcha" in body_lower else "js_pow",
            recommended_action="harvest_antibot_clearance" if is_blocked else "none",
        )

    # 6. AWS WAF Captcha / Challenge (detecting amzn-waf-action or aws-waf-token)
    if (
        h_lower.get("x-amzn-waf-action") == "challenge"
        or "aws-waf-token" in c_lower
        or "token.awswaf.com" in body_lower
    ):
        return AntibotDetectionResult(
            detected=True,
            provider="aws_waf",
            confidence=0.96,
            reason="AWS WAF challenge or captcha active",
            status_code=status_code,
            challenge_type="js_pow",
            recommended_action=(
                "harvest_antibot_clearance" if status_code in (403, 405) else "none"
            ),
        )

    # 7. Generic Empty Challenge Stub
    if status_code in (403, 429, 503) or (status_code == 200 and len(raw_body) < 2500):
        has_scripts = bool(_HTML_SCRIPT_RE.search(raw_body))
        links = _HTML_LINK_RE.findall(raw_body)
        if has_scripts and len(links) <= 1 and len(raw_body) < 3500:
            return AntibotDetectionResult(
                detected=True,
                provider="generic_stub",
                confidence=0.80,
                reason=(
                    f"Subpath returned status {status_code} with an empty script stub "
                    f"({len(raw_body)} bytes, {len(links)} links)"
                ),
                status_code=status_code,
                challenge_type="js_pow",
                recommended_action="harvest_antibot_clearance",
            )

    return AntibotDetectionResult(
        detected=False,
        provider="none",
        confidence=1.0,
        reason="No anti-bot barrier detected",
        status_code=status_code,
        challenge_type="none",
        recommended_action="none",
    )
