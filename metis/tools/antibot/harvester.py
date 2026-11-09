"""Headless stealth browser driver for harvesting anti-bot clearance tokens."""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from metis.tools.antibot.detection import detect_antibot_barrier
from metis.tools.antibot.storage import _clean_domain, save_clearance


logger = logging.getLogger(__name__)

_DEFAULT_STEALTH_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def build_sandbox_harvest_script(
    target_url: str,
    max_wait: int = 15,
    session_name: str = "antibot_harvest",
) -> str:
    """Generate a Python script to execute inside the sandbox to solve bot challenges."""
    # Note: Double curly braces for Python f-string escaping
    return f"""import json
import os
import subprocess
import time
from urllib.parse import urlparse

target_url = {json.dumps(target_url)}
max_wait = {int(max_wait)}
session = {json.dumps(session_name)}

stealth_js = \"\"\"
try {{
    Object.defineProperty(navigator, 'webdriver', {{ get: () => undefined }});
    Object.defineProperty(navigator, 'plugins', {{ get: () => [1, 2, 3, 4, 5] }});
    Object.defineProperty(navigator, 'languages', {{ get: () => ['en-US', 'en'] }});
    window.chrome = {{ runtime: {{}} }};

    const _getParameter = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function(parameter) {{
        if (parameter === 37445) return 'Google Inc. (NVIDIA)';
        if (parameter === 37446) return 'ANGLE (NVIDIA, GeForce RTX 3080 Direct3D11)';
        return _getParameter.apply(this, arguments);
    }};
}} catch(e) {{}}
\"\"\"

result = {{
    "success": False,
    "provider": "unknown",
    "cookies": {{}},
    "user_agent": {json.dumps(_DEFAULT_STEALTH_USER_AGENT)},
    "cleared": False,
    "error": None,
}}

try:
    # 1. Open target URL in dedicated session
    open_cmd = ["agent-browser", "--session", session, "open", target_url]
    subprocess.run(open_cmd, capture_output=True, timeout=30)

    # 2. Inject stealth hooks
    eval_proc = subprocess.Popen(
        ["agent-browser", "--session", session, "eval", "--stdin"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    eval_proc.communicate(input=stealth_js, timeout=10)

    # 3. Micro-interaction: natural scrolling and pointer entropy
    subprocess.run(["agent-browser", "--session", session, "scroll", "down", "300"], capture_output=True, timeout=10)
    time.sleep(0.8)
    subprocess.run(["agent-browser", "--session", session, "scroll", "up", "150"], capture_output=True, timeout=10)

    try:
        snap = subprocess.run(
            ["agent-browser", "--session", session, "snapshot", "-i", "--json"],
            capture_output=True,
            timeout=10,
            text=True,
        )
        if snap.stdout and "@e1" in snap.stdout:
            subprocess.run(["agent-browser", "--session", session, "hover", "@e1"], capture_output=True, timeout=10)
    except Exception:
        pass

    # 4. Polling loop: monitor challenge settlement tokens
    start_time = time.time()
    state_file = f"/tmp/antibot_state_{{session}}.json"
    cleared = False
    detected_provider = "generic"

    while time.time() - start_time < max_wait:
        subprocess.run(
            ["agent-browser", "--session", session, "state", "save", state_file],
            capture_output=True,
            timeout=10,
        )
        raw_cookies = []
        if os.path.exists(state_file):
            try:
                with open(state_file, "r", encoding="utf-8") as f:
                    state_data = json.load(f)
                raw_cookies = state_data.get("cookies", [])
            except Exception:
                raw_cookies = []

        cookie_map = {{}}
        for c in raw_cookies:
            if isinstance(c, dict) and "name" in c and "value" in c:
                cookie_map[str(c["name"])] = str(c["value"])

        # Check for signature tokens
        # Kasada: KP_UIDz
        if "KP_UIDz" in cookie_map or "kp_uidz" in cookie_map:
            detected_provider = "kasada"
            cleared = True
            break

        # Cloudflare: cf_clearance
        if "cf_clearance" in cookie_map:
            detected_provider = "cloudflare"
            cleared = True
            break

        # DataDome: datadome
        if "datadome" in cookie_map:
            detected_provider = "datadome"
            cleared = True
            break

        # Akamai: _abck with ~0~
        if "_abck" in cookie_map and "~0~" in cookie_map["_abck"]:
            detected_provider = "akamai"
            cleared = True
            break

        # PerimeterX: _px3 or _pxde
        if "_px3" in cookie_map or "_pxde" in cookie_map:
            detected_provider = "perimeterx"
            cleared = True
            break

        # AWS WAF: aws-waf-token
        if "aws-waf-token" in cookie_map:
            detected_provider = "aws_waf"
            cleared = True
            break

        # If any cookies were harvested and 3+ seconds elapsed
        if cookie_map and (time.time() - start_time) > 4:
            cleared = True
            break

        time.sleep(1.0)
        subprocess.run(["agent-browser", "--session", session, "scroll", "down", "100"], capture_output=True, timeout=5)
        time.sleep(0.3)
        subprocess.run(["agent-browser", "--session", session, "scroll", "up", "100"], capture_output=True, timeout=5)

    result["success"] = bool(cookie_map)
    result["provider"] = detected_provider
    result["cookies"] = cookie_map
    result["cleared"] = cleared

    # Clean up state file
    try:
        if os.path.exists(state_file):
            os.remove(state_file)
    except Exception:
        pass

except Exception as exc:
    result["error"] = str(exc)

print(json.dumps(result))
"""


async def harvest_clearance_in_sandbox(
    sandbox_session: Any,
    target_url: str,
    max_wait: int = 15,
    session_name: str = "antibot_harvest",
) -> dict[str, Any]:
    """Execute the stealth harvest script inside the container sandbox."""
    script = build_sandbox_harvest_script(
        target_url, max_wait=max_wait, session_name=session_name
    )
    try:
        exec_res = await sandbox_session.exec("python3", "-c", script, timeout=max_wait + 35)
        if exec_res.ok():
            stdout = exec_res.stdout.decode("utf-8", errors="replace").strip()
            last_line = stdout.splitlines()[-1] if stdout else ""
            parsed = json.loads(last_line)
            if isinstance(parsed, dict):
                cookies = parsed.get("cookies", {})
                user_agent = parsed.get("user_agent", _DEFAULT_STEALTH_USER_AGENT)
                provider = parsed.get("provider", "generic")
                domain = _clean_domain(target_url)

                if cookies:
                    save_clearance(
                        domain=domain,
                        cookies=cookies,
                        user_agent=user_agent,
                        provider=provider,
                    )
                return parsed
    except Exception as exc:  # noqa: BLE001
        logger.debug("Sandbox anti-bot harvest failed: %s", exc)

    return {"success": False, "error": "Sandbox execution failed"}


async def harvest_clearance_fallback(
    target_url: str,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Fallback HTTP probe to harvest cookies and identify bot barriers without a browser."""
    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            verify=False,  # noqa: S501 # nosec B501
            headers={"User-Agent": _DEFAULT_STEALTH_USER_AGENT},
            follow_redirects=True,
        ) as client:
            resp = await client.get(target_url)
            cookies = dict(resp.cookies.items())
            headers = dict(resp.headers.items())
            detection = detect_antibot_barrier(
                status_code=resp.status_code,
                headers=headers,
                body=resp.text,
                cookies=cookies,
            )
            domain = _clean_domain(target_url)
            if cookies:
                save_clearance(
                    domain=domain,
                    cookies=cookies,
                    user_agent=_DEFAULT_STEALTH_USER_AGENT,
                    provider=detection.provider,
                )
            return {
                "success": bool(cookies),
                "provider": detection.provider,
                "cookies": cookies,
                "user_agent": _DEFAULT_STEALTH_USER_AGENT,
                "cleared": not detection.detected or resp.status_code == 200,
                "detection": detection.to_dict(),
            }
    except Exception as exc:  # noqa: BLE001
        logger.debug("HTTP fallback anti-bot harvest failed: %s", exc)
        return {"success": False, "error": str(exc)}
