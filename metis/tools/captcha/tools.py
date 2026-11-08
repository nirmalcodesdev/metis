"""Autonomous CAPTCHA and anti-bot challenge solving tool using PyPasser.

Enables the Authentication Specialist and autonomous offensive agents to bypass:
1. reCAPTCHA v3 via pure HTTP anchor extraction (fast, zero browser overhead).
2. reCAPTCHA v2 via audio challenge speech-to-text solving.
3. Cloudflare Turnstile & anti-bot interstitial walls for clearance cookies and tokens.
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import logging
import random
import re
from typing import Any, Literal
from urllib.parse import parse_qs, unquote, urlparse, urlsplit

import httpx
from agents import RunContextWrapper, function_tool

from metis.config import load_settings
from metis.tools.proxy_manager.engine import get_proxy_manager


logger = logging.getLogger(__name__)

STEALTH_CHROMIUM_ARGS = [
    "--disable-blink-features=AutomationControlled",
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-infobars",
    "--window-size=1920,1080",
    "--disable-dev-shm-usage",
]

STEALTH_INIT_SCRIPT = """
Object.defineProperty(navigator, 'webdriver', {
    get: () => undefined
});
if (!window.chrome) {
    window.chrome = { runtime: {} };
}
"""

# Try importing PyPasser if available in current Python environment
try:
    import pypasser
    from pypasser.antibot import cloudflare as pypasser_cloudflare
    from pypasser.captcha import recaptcha as pypasser_recaptcha
    from pypasser.captcha import turnstile as pypasser_turnstile
    from pypasser.exceptions import IpBlock as PyPasserIpBlock
    _HAS_PYPASSER = True
except ImportError:
    pypasser = None
    pypasser_recaptcha = None
    pypasser_turnstile = None
    pypasser_cloudflare = None
    PyPasserIpBlock = None
    _HAS_PYPASSER = False


def _format_playwright_proxy(proxy_url: str | None) -> dict[str, str] | None:
    """Convert proxy URL into Playwright's required dict structure with separated auth."""
    if not proxy_url or not proxy_url.strip():
        return None
    parsed = urlsplit(proxy_url.strip())
    scheme = parsed.scheme or "http"
    host = parsed.hostname
    if not host:
        return None
    port = parsed.port or (443 if scheme == "https" else 80)
    proxy_dict: dict[str, str] = {"server": f"{scheme}://{host}:{port}"}
    if parsed.username:
        proxy_dict["username"] = unquote(parsed.username)
    if parsed.password:
        proxy_dict["password"] = unquote(parsed.password)
    return proxy_dict


def _resolve_effective_proxy(explicit_proxy: str = "") -> str | None:
    """Resolve active proxy URL from argument or global ProxyManager.

    If an explicit proxy URL is passed without credentials but matches the configured
    proxy server/host, automatically inject credentials from ProxyManager to prevent HTTP 407.
    """
    if explicit_proxy.strip():
        proxy_val = explicit_proxy.strip()
        parsed = urlsplit(proxy_val)
        if not parsed.username:
            mgr = get_proxy_manager()
            if mgr.username:
                configured_server = mgr.server or ""
                configured_host = urlsplit(configured_server).hostname
                if configured_host and (parsed.hostname == configured_host or configured_host in proxy_val):
                    return mgr.get_effective_proxy_url(with_auth=True)
        return proxy_val
    return get_proxy_manager().get_effective_proxy_url(with_auth=True)


def _is_ip_block_error(exc: Exception) -> bool:
    """Detect Google or anti-bot egress IP blocks and automated query rate limits."""
    err_str = str(exc).lower()
    exc_name = exc.__class__.__name__
    return (
        exc_name == "IpBlock"
        or (PyPasserIpBlock is not None and isinstance(exc, PyPasserIpBlock))
        or "take a break or change your ip" in err_str
        or "automated queries" in err_str
        or "ip block" in err_str
        or "rc-doscaptcha" in err_str
        or "unusual traffic" in err_str
        or ("blocked" in err_str and "ip" in err_str)
    )


def _is_proxy_auth_error(exc: Exception) -> bool:
    """Detect HTTP 407 Proxy Authentication Required errors."""
    err_str = str(exc).lower()
    return (
        "407" in err_str
        or "proxy authentication required" in err_str
        or "proxyauth" in err_str
        or "proxy auth" in err_str
    )


def _format_proxy_auth_error(exc: Exception) -> str:
    """Format structured response when proxy authentication fails."""
    return json.dumps(
        {
            "success": False,
            "proxy_auth_error": True,
            "error": f"Proxy authentication failed (HTTP 407 Proxy Authentication Required): {exc}",
            "recommendation": (
                "Verify proxy username and password in settings or environment variables. "
                "If using Webshare, verify your credentials or test with `manage_proxy(action='test')`."
            ),
        },
        indent=2,
    )


async def _get_agent_browser_cdp_url(session_name: str = "") -> str | None:
    """Query the active CDP WebSocket URL from the running agent-browser daemon."""
    cmd = ["agent-browser"]
    if session_name:
        cmd.extend(["--session", session_name])
    cmd.extend(["get", "cdp-url"])
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await proc.communicate()
        if proc.returncode == 0:
            for raw_line in stdout.decode("utf-8", errors="replace").splitlines():
                clean_line = raw_line.strip()
                if clean_line.startswith(("ws://", "http://")):
                    return clean_line
    except Exception as exc:
        logger.debug("Failed to resolve CDP url via agent-browser CLI: %s", exc)
    return None


def _generate_bezier_curve(
    start: tuple[float, float],
    end: tuple[float, float],
    steps: int = 25,
) -> list[tuple[float, float]]:
    """Generate human-like mouse trajectory using cubic Bezier curve."""
    x0, y0 = start
    x3, y3 = end
    dx = x3 - x0
    dy = y3 - y0

    # Intermediate control points with random arcs and jitter
    ctrl_offset_1 = random.uniform(-35, 35)
    ctrl_offset_2 = random.uniform(-35, 35)

    x1 = x0 + dx * random.uniform(0.2, 0.4) + ctrl_offset_1
    y1 = y0 + dy * random.uniform(0.2, 0.4) + ctrl_offset_1
    x2 = x0 + dx * random.uniform(0.6, 0.8) + ctrl_offset_2
    y2 = y0 + dy * random.uniform(0.6, 0.8) + ctrl_offset_2

    points: list[tuple[float, float]] = []
    for i in range(steps + 1):
        t = i / steps
        x = ((1 - t) ** 3) * x0 + 3 * ((1 - t) ** 2) * t * x1 + 3 * (1 - t) * (t ** 2) * x2 + (t ** 3) * x3
        y = ((1 - t) ** 3) * y0 + 3 * ((1 - t) ** 2) * t * y1 + 3 * (1 - t) * (t ** 2) * y2 + (t ** 3) * y3
        points.append((round(x, 2), round(y, 2)))
    return points


async def _human_move_and_click(page: Any, locator: Any) -> bool:
    """Move cursor along human-like Bezier curve to element, hover, and dwell-click."""
    try:
        box = await locator.bounding_box()
    except Exception:
        box = None

    if not box:
        try:
            await locator.click(delay=random.randint(65, 115))
            return True
        except Exception:
            return False

    target_x = box["x"] + box["width"] * random.uniform(0.35, 0.65)
    target_y = box["y"] + box["height"] * random.uniform(0.35, 0.65)

    start_x = random.uniform(50, 200)
    start_y = random.uniform(50, 200)

    path = _generate_bezier_curve((start_x, start_y), (target_x, target_y), steps=20)
    for px, py in path:
        await page.mouse.move(px, py)
        await asyncio.sleep(random.uniform(0.004, 0.012))

    # Realistic hover pause before mousedown
    await asyncio.sleep(random.uniform(0.12, 0.22))
    await page.mouse.down()
    # Realistic dwell time for click
    await asyncio.sleep(random.uniform(0.065, 0.115))
    await page.mouse.up()
    return True


def _transcribe_audio_bytes(audio_bytes: bytes) -> str:
    """Convert MP3 audio bytes to WAV and transcribe via speech recognition."""
    import warnings

    try:
        import imageio_ffmpeg

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            import pydub

        pydub.AudioSegment.converter = imageio_ffmpeg.get_ffmpeg_exe()
        import speech_recognition as sr
    except Exception as exc:
        raise RuntimeError(f"Speech recognition dependencies missing or unavailable: {exc}") from exc

    seg = pydub.AudioSegment.from_file(io.BytesIO(audio_bytes), format="mp3")
    wav_io = io.BytesIO()
    seg.export(wav_io, format="wav")
    wav_io.seek(0)

    recognizer = sr.Recognizer()
    with sr.AudioFile(wav_io) as source:
        audio_data = recognizer.record(source)

    try:
        return recognizer.recognize_google(audio_data)
    except sr.UnknownValueError:
        raise RuntimeError("Speech recognition could not understand the challenge audio") from None
    except sr.RequestError as exc:
        raise RuntimeError(f"Speech recognition service request failed: {exc}") from exc


async def _extract_recaptcha_token(page: Any, anchor_frame: Any | None = None) -> str:
    """Extract minted reCAPTCHA token from top page DOM or anchor iframe."""
    try:
        val = await page.evaluate("""
        () => {
            const els = document.querySelectorAll(
                'textarea[name="g-recaptcha-response"], input[name="g-recaptcha-response"], ' +
                '#g-recaptcha-response, [name="g-recaptcha-response-enterprise"], ' +
                'textarea[id*="g-recaptcha-response"], input[id*="g-recaptcha-response"]'
            );
            for (const el of els) {
                if (el.value && el.value.trim().length > 20) return el.value.trim();
            }
            if (window.grecaptcha && typeof window.grecaptcha.getResponse === 'function') {
                try {
                    const r = window.grecaptcha.getResponse();
                    if (r && r.trim().length > 20) return r.trim();
                } catch (e) {}
            }
            if (window.grecaptcha && window.grecaptcha.enterprise && typeof window.grecaptcha.enterprise.getResponse === 'function') {
                try {
                    const r = window.grecaptcha.enterprise.getResponse();
                    if (r && r.trim().length > 20) return r.trim();
                } catch (e) {}
            }
            return '';
        }
        """)
        if val and len(val) > 20:
            return str(val).strip()
    except Exception as exc:
        logger.debug("Failed extracting token from page DOM: %s", exc)

    if anchor_frame is not None:
        try:
            token_el = anchor_frame.locator("#recaptcha-token, #g-recaptcha-response")
            val = (await token_el.input_value()) or ""
            if val and len(val) > 20:
                return str(val).strip()
        except Exception as exc:
            logger.debug("Failed extracting token from anchor frame: %s", exc)

    return ""


async def _attach_token_to_form(page: Any, token: str) -> None:
    """Attach the token to form inputs in the parent DOM for AJAX/POST submissions."""
    try:
        await page.evaluate("""
        (tok) => {
            const fields = ['g-recaptcha-response', 'g-recaptcha-response-enterprise', 'recaptcha_token'];
            for (const name of fields) {
                let el = document.querySelector(`input[name="${name}"], textarea[name="${name}"]`);
                if (!el) {
                    el = document.createElement('input');
                    el.type = 'hidden';
                    el.name = name;
                    (document.forms[0] || document.body).appendChild(el);
                }
                el.value = tok;
            }
        }
        """, token)
    except Exception as exc:
        logger.debug("Failed to auto-attach token to DOM: %s", exc)


async def _solve_recaptcha_checkbox(
    target_page: Any,
    is_enterprise: bool = False,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Solve reCAPTCHA v2 / Enterprise Checkbox widget via OOPIF piercing, humanized mouse physics,
    silent pass detection, and speech-to-text audio fallback.
    """
    captcha_name = "recaptcha_enterprise" if is_enterprise else "recaptcha_v2"
    display_name = "reCAPTCHA Enterprise" if is_enterprise else "reCAPTCHA v2"

    anchor_frame = target_page.frame_locator(
        'iframe[src*="recaptcha/enterprise/anchor"], iframe[src*="recaptcha/api2/anchor"]'
    ).first

    checkbox = anchor_frame.locator("#recaptcha-anchor, .recaptcha-checkbox")
    try:
        await checkbox.wait_for(state="attached", timeout=6000)
    except Exception as exc:
        raise RuntimeError(f"Could not locate {display_name} checkbox in anchor frame: {exc}") from exc

    # 1. Check if already checked
    try:
        if (await checkbox.get_attribute("aria-checked")) == "true":
            token = await _extract_recaptcha_token(target_page, anchor_frame)
            if token:
                await _attach_token_to_form(target_page, token)
                return {
                    "success": True,
                    "captcha_type": captcha_name,
                    "mode": "live_attach_cdp",
                    "silent_pass": True,
                    "token": token,
                    "attached_to_form": True,
                    "note": f"{display_name} checkbox was already verified; token extracted and attached to form.",
                }
    except Exception:
        pass

    # 2. Humanized cursor movement & dwell click
    clicked = await _human_move_and_click(target_page, checkbox)
    if not clicked:
        raise RuntimeError(f"Failed to click {display_name} checkbox")

    # 3. Poll for silent pass (up to 3.5 seconds)
    start_time = asyncio.get_event_loop().time()
    while asyncio.get_event_loop().time() - start_time < 3.5:
        try:
            val = await checkbox.get_attribute("aria-checked")
            if val == "true":
                token = await _extract_recaptcha_token(target_page, anchor_frame)
                if token:
                    await _attach_token_to_form(target_page, token)
                    return {
                        "success": True,
                        "captcha_type": captcha_name,
                        "mode": "live_attach_cdp",
                        "silent_pass": True,
                        "token": token,
                        "attached_to_form": True,
                        "note": f"{display_name} checkbox passed silently via humanized mouse simulation.",
                    }
        except Exception:
            pass
        await asyncio.sleep(0.25)

    # 4. Silent pass did not occur -> check for challenge bframe
    bframe = target_page.frame_locator(
        'iframe[src*="recaptcha/enterprise/bframe"], iframe[src*="recaptcha/api2/bframe"]'
    ).first

    audio_btn = bframe.locator("#recaptcha-audio-button")
    audio_available = False
    try:
        await audio_btn.wait_for(state="visible", timeout=3000)
        audio_available = True
    except Exception:
        audio_available = False

    if audio_available:
        # Click audio challenge button with human movement
        await _human_move_and_click(target_page, audio_btn)
        await asyncio.sleep(1.5)

        # Check for rc-doscaptcha (Google's IP block / automated query flag)
        doscaptcha = bframe.locator(
            ".rc-doscaptcha-header, .rc-doscaptcha-body, text='automated queries', text='Try again later'"
        )
        is_blocked = False
        try:
            count = await doscaptcha.count()
            if count > 0:
                is_blocked = True
        except Exception:
            pass

        if is_blocked:
            raise RuntimeError("rc-doscaptcha: Google detected automated queries / IP block on audio challenge")

        # Locate audio source URL
        audio_src = ""
        try:
            audio_el = bframe.locator("#audio-source")
            audio_src = (await audio_el.get_attribute("src")) or ""
        except Exception:
            pass

        if not audio_src:
            try:
                link_el = bframe.locator(".rc-audiochallenge-tdownload-link, a[href*='audio.mp3']")
                audio_src = (await link_el.get_attribute("href")) or ""
            except Exception:
                pass

        if audio_src:
            # Fetch audio bytes directly inside browser context to retain session/cookies
            audio_b64 = await target_page.evaluate("""
            async (url) => {
                const resp = await fetch(url);
                if (!resp.ok) throw new Error("Audio download returned HTTP " + resp.status);
                const buf = await resp.arrayBuffer();
                const bytes = new Uint8Array(buf);
                let binary = '';
                for (let i = 0; i < bytes.byteLength; i++) {
                    binary += String.fromCharCode(bytes[i]);
                }
                return btoa(binary);
            }
            """, audio_src)

            audio_bytes = base64.b64decode(audio_b64)
            transcription = _transcribe_audio_bytes(audio_bytes)
            logger.info("Transcribed audio challenge text: %s", transcription)

            audio_input = bframe.locator("#audio-response")
            await audio_input.fill(transcription)
            await asyncio.sleep(random.uniform(0.3, 0.6))

            verify_btn = bframe.locator("#recaptcha-verify-button")
            await _human_move_and_click(target_page, verify_btn)
            await asyncio.sleep(2.0)

            token = await _extract_recaptcha_token(target_page, anchor_frame)
            if token:
                await _attach_token_to_form(target_page, token)
                return {
                    "success": True,
                    "captcha_type": captcha_name,
                    "mode": "live_attach_cdp",
                    "audio_solved": True,
                    "transcription": transcription,
                    "token": token,
                    "attached_to_form": True,
                    "note": f"{display_name} solved via automated audio challenge speech recognition.",
                }

    # 5. Fallback if audio challenge not available or image grid forced
    token = await _extract_recaptcha_token(target_page, anchor_frame)
    if token:
        await _attach_token_to_form(target_page, token)
        return {
            "success": True,
            "captcha_type": captcha_name,
            "mode": "live_attach_cdp",
            "token": token,
            "attached_to_form": True,
            "note": f"{display_name} token retrieved.",
        }

    return {
        "success": False,
        "requires_interactive_gateway": True,
        "captcha_type": captcha_name,
        "error": (
            f"{display_name} presented an interactive image grid challenge that cannot be solved silently or via audio. "
            "Audio challenge was either blocked or disabled by Google on this domain."
        ),
        "suggested_action": f"launch_interactive_browser_gateway(target_url='{target_page.url}')",
        "recommendation": (
            "Invoke `launch_interactive_browser_gateway(target_url=...)` and wait for user to complete the "
            "one-time interactive image verification. Once solved, subsequent requests replay the authenticated session."
        ),
    }


async def _solve_via_cdp(
    cdp_url: str,
    target_url: str = "",
    captcha_type: str = "auto",
    site_key: str = "",
    action: str = "",
) -> dict[str, Any]:
    """Connect directly to a running browser via CDP and solve the challenge in-place."""
    from playwright.async_api import async_playwright

    async with async_playwright() as p:
        browser = await p.chromium.connect_over_cdp(cdp_url)
        try:
            target_page = None
            for ctx in browser.contexts:
                for page in ctx.pages:
                    if target_url and target_url in page.url:
                        target_page = page
                        break
                if target_page:
                    break

            if not target_page and browser.contexts and browser.contexts[0].pages:
                target_page = browser.contexts[0].pages[0]

            if not target_page:
                raise RuntimeError("No active page found in running browser via CDP")

            # Inject anti-detection stealth overrides into target page before solving
            try:
                await target_page.evaluate(
                    "() => { "
                    "try { Object.defineProperty(navigator, 'webdriver', { get: () => undefined }); } catch (e) {} "
                    "if (!window.chrome) { window.chrome = { runtime: {} }; } "
                    "}"
                )
            except Exception as stealth_exc:
                logger.debug("CDP stealth injection failed: %s", stealth_exc)

            # Analyze page environment for reCAPTCHA v2 checkbox, v3, or Enterprise
            recaptcha_page_info = await target_page.evaluate("""
            () => {
                const hasEnterprise = Boolean(window.grecaptcha && window.grecaptcha.enterprise);
                const hasStandard = Boolean(window.grecaptcha);

                const anchorIframe = document.querySelector(
                    'iframe[src*="recaptcha/enterprise/anchor"], iframe[src*="recaptcha/api2/anchor"]'
                );
                let hasAnchor = Boolean(anchorIframe);
                let isCheckbox = false;
                let isEnterpriseAnchor = false;

                if (anchorIframe) {
                    const src = anchorIframe.getAttribute('src') || '';
                    isEnterpriseAnchor = src.includes('enterprise');
                    if (!src.includes('size=invisible')) {
                        isCheckbox = true;
                    }
                }

                const gRecaptchaDiv = document.querySelector('.g-recaptcha, #g-recaptcha');
                if (gRecaptchaDiv) {
                    const sizeAttr = gRecaptchaDiv.getAttribute('data-size');
                    if (sizeAttr !== 'invisible') {
                        isCheckbox = true;
                    }
                }

                let discoveredSiteKey = null;
                for (const s of document.querySelectorAll('script[src*="render="]')) {
                    const m = s.src.match(/[?&]render=([^&]+)/);
                    if (m && m[1] && m[1] !== 'explicit') {
                        discoveredSiteKey = m[1];
                        break;
                    }
                }
                if (!discoveredSiteKey) {
                    const el = document.querySelector('[data-sitekey]');
                    if (el) discoveredSiteKey = el.getAttribute('data-sitekey');
                }
                if (!discoveredSiteKey && anchorIframe) {
                    const src = anchorIframe.getAttribute('src') || '';
                    const m = src.match(/[?&]k=([^&]+)/);
                    if (m && m[1]) discoveredSiteKey = m[1];
                }
                if (!discoveredSiteKey) {
                    const keys = ['RECAPTCHA_SITE_KEY', 'recaptchaSiteKey', 'recaptcha_key', 'siteKey', 'sitekey'];
                    for (const k of keys) {
                        if (window[k] && typeof window[k] === 'string') { discoveredSiteKey = window[k]; break; }
                        if (window.__CONFIG__ && window.__CONFIG__[k]) { discoveredSiteKey = window.__CONFIG__[k]; break; }
                        if (window.gon && window.gon[k]) { discoveredSiteKey = window.gon[k]; break; }
                        if (window.__ENV__ && window.__ENV__[k]) { discoveredSiteKey = window.__ENV__[k]; break; }
                    }
                }

                const actionCandidates = new Set();
                const scripts = Array.from(document.querySelectorAll('script')).map(s => s.textContent || '').join('\\n');
                const regex = /(?:action|event)\\s*:\\s*['"]([a-zA-Z0-9_\\-\\/]{2,30})['"]/g;
                let match;
                while ((match = regex.exec(scripts)) !== null) {
                    const act = match[1].toLowerCase();
                    if (!['top', 'bottom', 'left', 'right', 'center', 'none', 'auto', 'true', 'false', 'utf-8'].includes(act)) {
                        actionCandidates.add(match[1]);
                    }
                }

                return {
                    has_enterprise: hasEnterprise || isEnterpriseAnchor,
                    has_standard: hasStandard,
                    has_anchor: hasAnchor,
                    is_checkbox: isCheckbox,
                    discovered_sitekey: discoveredSiteKey,
                    action_candidates: Array.from(actionCandidates).slice(0, 10),
                };
            }
            """)

            is_checkbox = bool(recaptcha_page_info.get("is_checkbox"))
            is_enterprise = bool(
                captcha_type == "recaptcha_enterprise"
                or recaptcha_page_info.get("has_enterprise")
            )

            # 1. reCAPTCHA Checkbox mode (Enterprise or Standard v2)
            if (
                is_checkbox
                or captcha_type == "recaptcha_v2"
                or (
                    captcha_type in ("auto", "recaptcha_enterprise")
                    and recaptcha_page_info.get("has_anchor")
                    and is_checkbox
                )
            ):
                return await _solve_recaptcha_checkbox(target_page, is_enterprise=is_enterprise)

            # 2. In-page reCAPTCHA Enterprise or v3 token minting (invisible widgets)
            if (
                captcha_type in ("recaptcha_enterprise", "recaptcha_v3")
                or (
                    captcha_type == "auto"
                    and (recaptcha_page_info.get("has_enterprise") or recaptcha_page_info.get("has_standard"))
                    and not is_checkbox
                )
            ):
                effective_key = site_key.strip() or recaptcha_page_info.get("discovered_sitekey") or ""
                candidate_actions = recaptcha_page_info.get("action_candidates", [])

                # Determine effective action name
                effective_act = action.strip()
                if not effective_act:
                    page_url_lower = target_page.url.lower()
                    if "register" in page_url_lower or "signup" in page_url_lower:
                        for cand in candidate_actions:
                            if cand.lower() in ("register", "signup", "registration", "create_account"):
                                effective_act = cand
                                break
                        if not effective_act:
                            effective_act = "register"
                    elif "login" in page_url_lower or "signin" in page_url_lower:
                        for cand in candidate_actions:
                            if cand.lower() in ("login", "signin", "auth"):
                                effective_act = cand
                                break
                        if not effective_act:
                            effective_act = "login"
                    elif candidate_actions:
                        effective_act = candidate_actions[0]
                    else:
                        effective_act = "submit"

                mint_result = await target_page.evaluate("""
                async ([key, act]) => {
                    const isEnt = Boolean(window.grecaptcha && window.grecaptcha.enterprise);
                    const targetObj = isEnt ? window.grecaptcha.enterprise : window.grecaptcha;
                    if (!targetObj) throw new Error("Neither grecaptcha nor grecaptcha.enterprise is loaded in page");

                    const tok = await new Promise((resolve, reject) => {
                        targetObj.ready(async () => {
                            try {
                                const opts = act ? {action: act} : undefined;
                                const t = await targetObj.execute(key || undefined, opts);
                                resolve(t);
                            } catch (e) {
                                reject(String(e));
                            }
                        });
                    });

                    if (!tok) throw new Error("grecaptcha.execute returned empty token");

                    // Auto-attach to form inputs for AJAX / POST submit
                    const fields = ['g-recaptcha-response', 'g-recaptcha-response-enterprise', 'recaptcha_token'];
                    let attachedCount = 0;
                    for (const name of fields) {
                        let el = document.querySelector(`input[name="${name}"], textarea[name="${name}"]`);
                        if (!el) {
                            el = document.createElement('input');
                            el.type = 'hidden';
                            el.name = name;
                            (document.forms[0] || document.body).appendChild(el);
                        }
                        el.value = tok;
                        attachedCount++;
                    }

                    return {
                        token: String(tok),
                        is_enterprise: isEnt,
                        attached_count: attachedCount,
                    };
                }
                """, [effective_key, effective_act])

                return {
                    "success": True,
                    "captcha_type": "recaptcha_enterprise" if mint_result["is_enterprise"] else "recaptcha_v3",
                    "mode": "live_attach_cdp",
                    "token": mint_result["token"],
                    "action_used": effective_act,
                    "site_key": effective_key,
                    "candidate_actions": candidate_actions,
                    "attached_to_form": True,
                    "note": (
                        f"Token minted in-page via {'grecaptcha.enterprise' if mint_result['is_enterprise'] else 'grecaptcha'} "
                        f"with action='{effective_act}' and attached to DOM form inputs (g-recaptcha-response). "
                        "If backend returns bad_captcha (action mismatch), pass action='<action_name>' explicitly or use launch_interactive_browser_gateway."
                    ),
                }

            # 3. Cloudflare Turnstile
            if captcha_type == "turnstile":
                if pypasser_turnstile is None:
                    raise RuntimeError("PyPasser turnstile module is not available")
                res = await pypasser_turnstile.asolve(target_page)
                token = getattr(res, "token", None) or str(res)
                cookies = {c["name"]: c["value"] for c in await target_page.context.cookies()}
                return {
                    "success": True,
                    "captcha_type": "turnstile",
                    "mode": "live_attach_cdp",
                    "token": str(token).strip(),
                    "cookies": cookies,
                    "note": "Cloudflare Turnstile cleared in-page; clearance cookies set in active session.",
                }

            raise RuntimeError(f"Unsupported in-page CAPTCHA type: {captcha_type}")
        finally:
            await browser.close()


async def _solve_recaptcha_v3_http(anchor_url: str, proxy: str = "") -> str:
    """Solve reCAPTCHA v3 or Enterprise using pure HTTP requests.

    Works with PyPasser (standard v3) or native HTTP fallback (supports Enterprise reload endpoint).
    """
    is_enterprise = "enterprise" in anchor_url.lower()

    if _HAS_PYPASSER and pypasser_recaptcha is not None and not is_enterprise:
        try:
            res = await pypasser_recaptcha.v3.asolve(anchor_url=anchor_url, proxy=proxy or None)
            if res and hasattr(res, "token") and res.token:
                return str(res.token).strip()
            if res and isinstance(res, str):
                return res.strip()
        except Exception as exc:
            if _is_ip_block_error(exc):
                raise
            logger.debug("PyPasser recaptcha.v3.asolve raised: %s, trying native HTTP", exc)

    # Native HTTP fallback for reCAPTCHA v3 / Enterprise anchor resolution
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
    }
    client_kwargs: dict[str, Any] = {
        "timeout": 15.0,
        "follow_redirects": True,
        "headers": headers,
    }
    if proxy:
        client_kwargs["proxy"] = proxy

    async with httpx.AsyncClient(**client_kwargs) as client:
        resp = await client.get(anchor_url)
        if resp.status_code == 407:
            raise RuntimeError("Proxy authentication required (HTTP 407)")
        if resp.status_code != 200:
            msg = f"reCAPTCHA v3/enterprise anchor returned HTTP {resp.status_code}"
            raise RuntimeError(msg)

        # Extract token from anchor response HTML
        token_match = re.search(r'id=["\']recaptcha-token["\'][^>]*value=["\']([^"\']+)["\']', resp.text)
        if not token_match:
            token_match = re.search(r'value=["\']([^"\']+)["\'][^>]*id=["\']recaptcha-token["\']', resp.text)

        if token_match:
            raw_token = token_match.group(1).strip()
            if len(raw_token) > 100:
                return raw_token

            parsed = urlsplit(anchor_url)
            reload_path = "/recaptcha/enterprise/reload" if is_enterprise else "/recaptcha/api2/reload"
            base_reload = f"{parsed.scheme}://{parsed.netloc}{reload_path}"
            qs = parse_qs(parsed.query)
            site_key = qs.get("k", [""])[0]

            reload_url = f"{base_reload}?k={site_key}"
            reload_payload = {"c": raw_token, "reason": "q", "k": site_key}
            reload_resp = await client.post(
                reload_url,
                data=reload_payload,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if reload_resp.status_code == 407:
                raise RuntimeError("Proxy authentication required (HTTP 407)")
            reload_match = re.search(r'rresp["\'],["\']([^"\']+)["\']', reload_resp.text)
            if reload_match:
                return reload_match.group(1).strip()

        msg = "Failed to parse reCAPTCHA v3/enterprise token from response"
        raise RuntimeError(msg)


async def _solve_recaptcha_v2_sync(
    target_url: str,
    proxy: str = "",
    is_enterprise: bool = False,
) -> str:
    """Solve reCAPTCHA v2 or Enterprise Checkbox using Playwright with stealth, OOPIF piercing,
    humanized mouse physics, and audio fallback.
    """
    from playwright.async_api import async_playwright

    launch_kwargs: dict[str, Any] = {
        "headless": True,
        "args": STEALTH_CHROMIUM_ARGS,
        "ignore_default_args": ["--enable-automation"],
    }
    pw_proxy = _format_playwright_proxy(proxy)
    if pw_proxy:
        launch_kwargs["proxy"] = pw_proxy

    async with async_playwright() as p:
        browser = await p.chromium.launch(**launch_kwargs)
        try:
            context = await browser.new_context(
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                ),
                viewport={"width": 1920, "height": 1080},
            )
            await context.add_init_script(STEALTH_INIT_SCRIPT)
            page = await context.new_page()
            await page.goto(target_url, wait_until="domcontentloaded", timeout=30000)

            # Solve via native checkbox solver
            res = await _solve_recaptcha_checkbox(page, is_enterprise=is_enterprise)
            if res.get("success") and res.get("token"):
                return str(res["token"]).strip()

            # If PyPasser is available as fallback for legacy standard v2
            if not is_enterprise and _HAS_PYPASSER and pypasser_recaptcha is not None:
                try:
                    pypasser_res = await pypasser_recaptcha.v2.asolve(page)
                    token = getattr(pypasser_res, "token", None) or str(pypasser_res)
                    if token and len(str(token).strip()) > 20:
                        return str(token).strip()
                except Exception as py_exc:
                    logger.debug("PyPasser fallback raised: %s", py_exc)

            if res.get("error"):
                raise RuntimeError(res["error"])
            raise RuntimeError("reCAPTCHA Checkbox solver failed to obtain a verified token")
        finally:
            await browser.close()


async def _solve_turnstile_sync(target_url: str, site_key: str = "", proxy: str = "") -> dict[str, Any]:
    """Solve Cloudflare Turnstile challenge using PyPasser or browser automation."""
    if _HAS_PYPASSER and pypasser_turnstile is not None:
        from playwright.async_api import async_playwright

        launch_kwargs: dict[str, Any] = {
            "headless": True,
            "args": STEALTH_CHROMIUM_ARGS,
            "ignore_default_args": ["--enable-automation"],
        }
        pw_proxy = _format_playwright_proxy(proxy)
        if pw_proxy:
            launch_kwargs["proxy"] = pw_proxy

        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(**launch_kwargs)
                try:
                    context = await browser.new_context(
                        user_agent=(
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                        ),
                        viewport={"width": 1920, "height": 1080},
                    )
                    await context.add_init_script(STEALTH_INIT_SCRIPT)
                    page = await context.new_page()
                    await page.goto(target_url, wait_until="domcontentloaded", timeout=30000)
                    res = await pypasser_turnstile.asolve(page)
                    cookies = {c["name"]: c["value"] for c in await page.context.cookies()}
                    token = getattr(res, "token", None) or str(res)
                    return {"token": str(token).strip(), "cookies": cookies}
                finally:
                    await browser.close()
        except Exception as exc:
            if _is_ip_block_error(exc) or _is_proxy_auth_error(exc):
                raise
            logger.debug("PyPasser turnstile.asolve raised: %s", exc)

    msg = (
        "Cloudflare Turnstile resolution requires PyPasser Turnstile module or "
        "harvesting clearance cookies via `agent-browser --session auth open <url>`"
    )
    raise RuntimeError(msg)


@function_tool(timeout=120, strict_mode=False)
async def solve_captcha(
    ctx: RunContextWrapper,
    target_url: str,
    captcha_type: Literal["recaptcha_v3", "recaptcha_v2", "recaptcha_enterprise", "turnstile", "auto"] = "auto",
    site_key: str = "",
    anchor_url: str = "",
    action: str = "",
    session_name: str = "",
    cdp_url: str = "",
    proxy: str = "",
) -> str:
    """Solve or bypass a CAPTCHA or anti-bot barrier using PyPasser or in-page browser execution.

    Supports:
    - In-page live attachment to running browsers (via CDP or session_name):
      Solves reCAPTCHA Enterprise, reCAPTCHA v3, reCAPTCHA v2, and Turnstile inside the active session.
      Automatically discovers sitekey, inspects loaded script chunks for action names, executes
      in-page token minting, and auto-attaches tokens to DOM form inputs (g-recaptcha-response).
    - Pure HTTP anchor solving for reCAPTCHA v3 and reCAPTCHA Enterprise.
    - Headless audio solving with Playwright anti-detection stealth for reCAPTCHA v2.
    - Resilient proxy failover: automatically falls back to direct sandbox egress if a proxy hop returns 407.

    Args:
        ctx: SDK run context.
        target_url: The URL of the page containing the CAPTCHA or protected form.
        captcha_type: 'recaptcha_v3', 'recaptcha_v2', 'recaptcha_enterprise', 'turnstile', or 'auto'.
        site_key: Public site key for reCAPTCHA/Turnstile if extracted from DOM/HTML/scripts.
        anchor_url: Raw anchor URL captured from network traffic (for reCAPTCHA v3/enterprise).
        action: Expected action name for reCAPTCHA v3/Enterprise (e.g. 'register', 'login', 'submit').
                If omitted, automatically discovered from loaded chunks and inline scripts.
        session_name: Name of active agent-browser session (e.g. 'user_a', 'auth') to solve in-page.
        cdp_url: Direct Chrome DevTools Protocol WebSocket URL from `agent-browser get cdp-url`.
        proxy: Optional proxy server URL to route solver requests through.

    Returns:
        JSON string containing success status, token, solution details, and clearance cookies.
    """
    del ctx  # Unused by solver logic
    norm_type = captcha_type.strip().lower()
    effective_proxy = _resolve_effective_proxy(proxy)

    # 1. Check for in-page Live-Attach CDP mode
    active_cdp = cdp_url.strip()
    if not active_cdp and session_name.strip():
        active_cdp = (await _get_agent_browser_cdp_url(session_name.strip())) or ""

    if active_cdp:
        try:
            cdp_result = await _solve_via_cdp(
                cdp_url=active_cdp,
                target_url=target_url,
                captcha_type=norm_type,
                site_key=site_key,
                action=action,
            )
            return json.dumps(cdp_result, indent=2)
        except Exception as exc:
            if _is_ip_block_error(exc):
                # Google/anti-bot IP reputation block
                return _format_ip_block_response(exc)
            if _is_proxy_auth_error(exc):
                return _format_proxy_auth_error(exc)
            logger.debug("Live-attach CDP solve failed: %s; falling back to direct solve", exc)

    # Auto-detection for standalone mode
    if norm_type == "auto":
        if anchor_url and ("recaptcha/enterprise/anchor" in anchor_url or "enterprise" in anchor_url):
            norm_type = "recaptcha_enterprise"
        elif anchor_url and "recaptcha/api2/anchor" in anchor_url:
            norm_type = "recaptcha_v3"
        elif "turnstile" in target_url.lower() or (site_key and site_key.startswith("0x4A")):
            norm_type = "turnstile"
        elif "enterprise" in target_url.lower():
            norm_type = "recaptcha_enterprise"
        else:
            norm_type = "recaptcha_v3" if anchor_url else "recaptcha_v2"

    try:
        if norm_type in ("recaptcha_v3", "recaptcha_enterprise"):
            effective_anchor = anchor_url
            if not effective_anchor and site_key and target_url:
                parsed = urlparse(target_url)
                encoded_origin = f"{parsed.scheme}://{parsed.netloc}:443" if parsed.scheme == "https" else f"{parsed.scheme}://{parsed.netloc}:80"
                anchor_prefix = (
                    "https://www.google.com/recaptcha/enterprise/anchor?"
                    if norm_type == "recaptcha_enterprise"
                    else "https://www.google.com/recaptcha/api2/anchor?"
                )
                effective_anchor = (
                    f"{anchor_prefix}"
                    f"ar=1&k={site_key}&co={encoded_origin}&hl=en&size=invisible"
                )

            if not effective_anchor:
                # Standalone reCAPTCHA Enterprise Checkbox resolution via headless browser
                if norm_type == "recaptcha_enterprise" and target_url:
                    used_proxy = bool(effective_proxy)
                    try:
                        token = await _solve_recaptcha_v2_sync(target_url, proxy=effective_proxy or "", is_enterprise=True)
                    except Exception as ent_exc:
                        if effective_proxy and (_is_proxy_auth_error(ent_exc) or "proxy" in str(ent_exc).lower()):
                            logger.warning("Proxy failed with %s; falling back to direct sandbox egress", ent_exc)
                            token = await _solve_recaptcha_v2_sync(target_url, proxy="", is_enterprise=True)
                            used_proxy = False
                        else:
                            raise
                    return json.dumps(
                        {
                            "success": True,
                            "captcha_type": norm_type,
                            "token": token,
                            "proxy_used": used_proxy,
                            "note": "reCAPTCHA Enterprise checkbox solved via autonomous browser automation.",
                        },
                        indent=2,
                    )
                return json.dumps(
                    {
                        "success": False,
                        "error": (
                            "reCAPTCHA v3/enterprise resolution requires either 'anchor_url' (from network traffic) "
                            "or 'site_key' and 'target_url'."
                        ),
                    }
                )

            used_proxy = bool(effective_proxy)
            try:
                token = await _solve_recaptcha_v3_http(effective_anchor, proxy=effective_proxy or "")
            except Exception as http_exc:
                if effective_proxy and (_is_proxy_auth_error(http_exc) or "proxy" in str(http_exc).lower()):
                    logger.warning("Proxy failed with %s; falling back to direct sandbox egress", http_exc)
                    token = await _solve_recaptcha_v3_http(effective_anchor, proxy="")
                    used_proxy = False
                else:
                    raise

            return json.dumps(
                {
                    "success": True,
                    "captcha_type": norm_type,
                    "token": token,
                    "proxy_used": used_proxy,
                    "note": (
                        f"{norm_type} token generated via pure HTTP. Token is valid for ~2 minutes; "
                        "submit immediately in form payload as 'g-recaptcha-response' or 'recaptcha_token'."
                    ),
                },
                indent=2,
            )

        if norm_type == "recaptcha_v2":
            used_proxy = bool(effective_proxy)
            try:
                token = await _solve_recaptcha_v2_sync(target_url, proxy=effective_proxy or "", is_enterprise=False)
            except Exception as v2_exc:
                if effective_proxy and (_is_proxy_auth_error(v2_exc) or "proxy" in str(v2_exc).lower()):
                    logger.warning("Proxy failed with %s; falling back to direct sandbox egress", v2_exc)
                    token = await _solve_recaptcha_v2_sync(target_url, proxy="", is_enterprise=False)
                    used_proxy = False
                else:
                    raise

            return json.dumps(
                {
                    "success": True,
                    "captcha_type": "recaptcha_v2",
                    "token": token,
                    "proxy_used": used_proxy,
                    "note": "reCAPTCHA v2 solved via autonomous browser simulation and audio challenge automation.",
                },
                indent=2,
            )

        if norm_type == "turnstile":
            used_proxy = bool(effective_proxy)
            try:
                res = await _solve_turnstile_sync(target_url, site_key=site_key, proxy=effective_proxy or "")
            except Exception as ts_exc:
                if effective_proxy and (_is_proxy_auth_error(ts_exc) or "proxy" in str(ts_exc).lower()):
                    logger.warning("Proxy failed with %s; falling back to direct sandbox egress", ts_exc)
                    res = await _solve_turnstile_sync(target_url, site_key=site_key, proxy="")
                    used_proxy = False
                else:
                    raise

            return json.dumps(
                {
                    "success": True,
                    "captcha_type": "turnstile",
                    "token": res.get("token"),
                    "cookies": res.get("cookies", {}),
                    "proxy_used": used_proxy,
                    "note": "Cloudflare Turnstile challenge resolved.",
                },
                indent=2,
            )

        return json.dumps(
            {
                "success": False,
                "error": f"Unsupported captcha_type '{captcha_type}'. Choose 'recaptcha_enterprise', 'recaptcha_v3', 'recaptcha_v2', or 'turnstile'.",
            }
        )

    except Exception as exc:
        if _is_ip_block_error(exc):
            return _format_ip_block_response(exc)
        if _is_proxy_auth_error(exc):
            return _format_proxy_auth_error(exc)

        logger.exception("Failed to solve CAPTCHA")
        return json.dumps(
            {
                "success": False,
                "captcha_type": norm_type,
                "error": f"CAPTCHA resolution failed: {exc}",
                "recommendation": (
                    "If using reCAPTCHA Enterprise and the backend returns 'bad_captcha', specify the exact "
                    "action name via action='<name>' or pass session_name/cdp_url to mint in-page. "
                    "If action discovery is not possible, call launch_interactive_browser_gateway(target_url=...) "
                    "and wait_for_user to complete one-time human-assisted registration/login."
                ),
            },
            indent=2,
        )


def _format_ip_block_response(exc: Exception) -> str:
    """Format a structured ip_blocked response and attempt rotation if configured."""
    settings = load_settings().proxy
    auto_rotated = False
    new_ip = None

    if settings.rotate_on_ip_block and settings.enabled:
        try:
            rot_res = get_proxy_manager().rotate()
            auto_rotated = rot_res.get("success", False)
            new_ip = rot_res.get("new_ip")
        except Exception as rot_exc:
            logger.debug("Auto IP rotation failed: %s", rot_exc)

    return json.dumps(
        {
            "success": False,
            "ip_blocked": True,
            "error": "Google reCAPTCHA or anti-bot provider has rate-limited this IP (automated queries detected).",
            "auto_rotated": auto_rotated,
            "new_ip": new_ip,
            "suggested_action": "manage_proxy(action='rotate')",
            "recommendation": (
                "Your egress IP is flagged by the anti-bot service. "
                "Invoke `manage_proxy(action='rotate')` to obtain a fresh IP, or enable rotating proxies."
            ),
        },
        indent=2,
    )
