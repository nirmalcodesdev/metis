"""Origin IP discovery and browser telemetry harvesting for edge CDN/WAF evasion.

Enables automated discovery of backend origin server IPs (bypassing Akamai,
Cloudflare, Fastly, and CloudFront edge reverse proxies via DNS, Certificate
Transparency, and direct Host-header probing) and browser-based telemetry harvesting
to solve client-side JavaScript bot challenges (Akamai `_abck`/`bm_sz`, Cloudflare
`cf_clearance`).
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import socket
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlsplit


if TYPE_CHECKING:
    from collections.abc import Iterable

import httpx
from agents import RunContextWrapper, function_tool

from metis.tools.antibot.storage import save_clearance
from metis.tools.primitives.tools import add_primitive
from metis.tools.principals.tools import add_principal
from metis.tools.proxy.caido_api import (
    register_origin_clearance_cookies,
    set_target_origin_ip,
)


logger = logging.getLogger(__name__)

# Known CDN CNAME and header markers
_CDN_CNAME_PATTERNS: tuple[tuple[str, str], ...] = (
    ("akamai", "akamaiedge.net"),
    ("akamai", "akamai.net"),
    ("akamai", "edgekey.net"),
    ("akamai", "akamaitechnologies.com"),
    ("akamai", "akamaistream.net"),
    ("cloudflare", "cloudflare.net"),
    ("cloudflare", "cloudflare.com"),
    ("cloudfront", "cloudfront.net"),
    ("fastly", "fastly.net"),
    ("fastly", "fastlylb.net"),
    ("incapsula", "incapdns.net"),
    ("incapsula", "imperva.net"),
    ("sucuri", "sucuri.net"),
)

_CDN_HEADER_MARKERS: tuple[tuple[str, str, str], ...] = (
    ("server", "akamaighost", "akamai"),
    ("x-akamai-transformed", "", "akamai"),
    ("cf-ray", "", "cloudflare"),
    ("server", "cloudflare", "cloudflare"),
    ("x-amz-cf-id", "", "cloudfront"),
    ("via", "cloudfront", "cloudfront"),
    ("x-fastly-request-id", "", "fastly"),
    ("server", "fastly", "fastly"),
    ("x-cdn", "incapsula", "incapsula"),
    ("x-iinfo", "", "incapsula"),
    ("server", "sucuri", "sucuri"),
)

_COMMON_ORIGIN_PREFIXES: tuple[str, ...] = (
    "origin",
    "direct",
    "backend",
    "dev",
    "staging",
    "api-origin",
    "mail",
    "webmail",
    "cpanel",
    "ftp",
    "internal",
    "admin",
    "app",
    "portal",
    "vpn",
)

_PROBE_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)


def _clean_domain(domain_or_url: str) -> str:
    """Normalize a URL or domain string to a bare lowercase domain hostname."""
    raw = (domain_or_url or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlsplit(raw)
        return (parsed.hostname or "").strip().lstrip(".")
    host = raw.split("/", 1)[0].split("?", 1)[0].strip().lstrip(".")
    if ":" in host and not host.startswith("["):
        return host.split(":", 1)[0].strip()
    return host


def _extract_title(html: str) -> str:
    """Extract inner text of HTML <title> tag."""
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if match:
        return " ".join(match.group(1).split()).strip()
    return ""


def _detect_cdn_markers(
    headers: dict[str, str],
    cnames: list[str] | None = None,
    body: str = "",
) -> tuple[str | None, list[str]]:
    """Detect CDN presence from CNAMEs, headers, and body error patterns."""
    matched_cdn: str | None = None
    indicators: list[str] = []

    # Check CNAMEs
    for cname in cnames or []:
        lowered_cname = cname.lower()
        for cdn_name, suffix in _CDN_CNAME_PATTERNS:
            if suffix in lowered_cname:
                matched_cdn = cdn_name
                indicators.append(f"CNAME '{cname}' contains '{suffix}' ({cdn_name})")

    # Check Headers
    lower_headers = {k.lower(): v.lower() for k, v in headers.items()}
    for hdr_key, expected_sub, cdn_name in _CDN_HEADER_MARKERS:
        if hdr_key in lower_headers:
            val = lower_headers[hdr_key]
            if not expected_sub or expected_sub in val:
                matched_cdn = matched_cdn or cdn_name
                indicators.append(f"Header '{hdr_key}: {headers.get(hdr_key)}' ({cdn_name})")

    # Check Body
    if "reference #" in body.lower() and "access denied" in body.lower():
        matched_cdn = matched_cdn or "akamai"
        indicators.append("Body matches Akamai 'Reference #... Access Denied' signature")
    elif "attention required! | cloudflare" in body.lower():
        matched_cdn = matched_cdn or "cloudflare"
        indicators.append("Body matches Cloudflare challenge signature")

    return matched_cdn, indicators


async def _resolve_ips(hostname: str) -> list[str]:
    """Resolve IPv4 addresses for a given hostname."""
    loop = asyncio.get_running_loop()
    try:
        addr_info = await loop.getaddrinfo(hostname, None, family=socket.AF_INET)
        ips: list[str] = []
        for item in addr_info:
            ip = item[4][0]
            try:
                parsed_ip = ipaddress.ip_address(ip)
                if not parsed_ip.is_loopback and not parsed_ip.is_link_local and ip not in ips:
                    ips.append(ip)
            except ValueError:
                continue
    except (socket.gaierror, OSError):
        return []
    else:
        return ips


def _extract_matching_subdomains(candidates: Iterable[str], domain: str) -> set[str]:
    """Normalize and filter candidate hostnames belonging to ``domain``."""
    found: set[str] = set()
    suffix = f".{domain}"
    for item in candidates:
        for line in str(item).splitlines():
            clean = line.strip().lower().lstrip("*.")
            if not clean or any(ch in clean for ch in (" ", "\t", "*", "/", "?", ":")):
                continue
            if clean == domain or clean.endswith(suffix):
                found.add(clean)
    return found


async def _query_crtsh(
    client: httpx.AsyncClient,
    domain: str,
    headers: dict[str, str],
) -> set[str]:
    """Query crt.sh JSON API with one retry to tolerate transient 502/504 edges."""
    url = f"https://crt.sh/?q=%25.{quote(domain, safe='.')}&output=json"
    for attempt in range(2):
        try:
            resp = await client.get(url, headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, list):
                    names = [
                        str(entry.get("name_value") or "")
                        for entry in data
                        if isinstance(entry, dict)
                    ]
                    return _extract_matching_subdomains(names, domain)
        except Exception:  # noqa: BLE001
            logger.debug("crt.sh attempt %d for %s failed", attempt + 1, domain)
        if attempt == 0:
            await asyncio.sleep(0.4)
    return set()


async def _query_certspotter(
    client: httpx.AsyncClient,
    domain: str,
    headers: dict[str, str],
) -> set[str]:
    """Query CertSpotter public issuance API as CT failover."""
    url = (
        f"https://api.certspotter.com/v1/issuances"
        f"?domain={quote(domain, safe='.')}&include_subdomains=true&expand=dns_names"
    )
    try:
        resp = await client.get(url, headers=headers)
        if resp.status_code != 200:
            return set()
        data = resp.json()
        if not isinstance(data, list):
            return set()
        names: list[str] = []
        for entry in data:
            if not isinstance(entry, dict):
                continue
            dns_names = entry.get("dns_names")
            if isinstance(dns_names, list):
                names.extend(str(name) for name in dns_names if name)
        return _extract_matching_subdomains(names, domain)
    except Exception:  # noqa: BLE001
        logger.debug("certspotter query for %s failed", domain)
        return set()


async def _query_hackertarget(
    client: httpx.AsyncClient,
    domain: str,
    headers: dict[str, str],
) -> set[str]:
    """Query HackerTarget hostsearch endpoint for passive DNS subdomains."""
    url = f"https://api.hackertarget.com/hostsearch/?q={quote(domain, safe='.')}"
    text_headers = {k: v for k, v in headers.items() if k.lower() != "accept"}
    try:
        resp = await client.get(url, headers=text_headers)
        if resp.status_code != 200:
            return set()
        candidates: list[str] = []
        for line in resp.text.splitlines():
            stripped = line.strip()
            lowered = stripped.lower()
            if not stripped or lowered.startswith(("error ", "api count exceeded")):
                continue
            candidates.append(stripped.split(",", 1)[0])
        return _extract_matching_subdomains(candidates, domain)
    except Exception:  # noqa: BLE001
        logger.debug("hackertarget query for %s failed", domain)
        return set()


async def _query_urlscan(
    client: httpx.AsyncClient,
    domain: str,
    headers: dict[str, str],
) -> set[str]:
    """Query urlscan.io public search API for indexed subdomains."""
    url = f"https://urlscan.io/api/v1/search/?q=domain:{quote(domain, safe='.')}&size=100"
    try:
        resp = await client.get(url, headers=headers)
        if resp.status_code != 200:
            return set()
        data = resp.json()
        results = data.get("results") if isinstance(data, dict) else None
        if not isinstance(results, list):
            return set()
        candidates: list[str] = []
        for entry in results:
            if not isinstance(entry, dict):
                continue
            page = entry.get("page")
            task = entry.get("task")
            if isinstance(page, dict) and page.get("domain"):
                candidates.append(str(page["domain"]))
            if isinstance(task, dict) and task.get("domain"):
                candidates.append(str(task["domain"]))
        return _extract_matching_subdomains(candidates, domain)
    except Exception:  # noqa: BLE001
        logger.debug("urlscan query for %s failed", domain)
        return set()


async def _query_rapiddns(
    client: httpx.AsyncClient,
    domain: str,
    headers: dict[str, str],
) -> set[str]:
    """Query RapidDNS HTML subdomain index as passive DNS failover."""
    url = f"https://rapiddns.io/subdomain/{quote(domain, safe='.')}?full=1"
    html_headers = {k: v for k, v in headers.items() if k.lower() != "accept"}
    try:
        resp = await client.get(url, headers=html_headers)
        if resp.status_code != 200:
            return set()
        matches = re.findall(rf"\b(?:[a-zA-Z0-9_-]+\.)+{re.escape(domain)}\b", resp.text)
        return _extract_matching_subdomains(matches, domain)
    except Exception:  # noqa: BLE001
        logger.debug("rapiddns query for %s failed", domain)
        return set()


async def _fetch_crtsh_subdomains(domain: str) -> list[str]:
    """Query Certificate Transparency logs with multi-source passive failover."""
    clean_domain = _clean_domain(domain)
    if not clean_domain:
        return []
    headers = {"User-Agent": _PROBE_USER_AGENT, "Accept": "application/json"}
    try:
        async with httpx.AsyncClient(
            timeout=10.0,
            verify=False,  # noqa: S501 # nosec B501
            follow_redirects=True,
        ) as client:
            results = await asyncio.gather(
                _query_crtsh(client, clean_domain, headers),
                _query_certspotter(client, clean_domain, headers),
                _query_hackertarget(client, clean_domain, headers),
                _query_urlscan(client, clean_domain, headers),
                _query_rapiddns(client, clean_domain, headers),
                return_exceptions=True,
            )
        found: set[str] = set()
        for res in results:
            if isinstance(res, set):
                found.update(res)
            elif isinstance(res, Exception):
                logger.debug("Subdomain source error for %s: %s", clean_domain, res)
        return sorted(found)
    except Exception:  # noqa: BLE001
        logger.debug("Multi-source CT/passive query for %s failed or timed out", clean_domain)
        return []


async def _fetch_baseline(domain: str) -> dict[str, Any]:
    """Fetch baseline response from target domain to compare origin responses against."""
    headers = {
        "User-Agent": _PROBE_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    timeout = 6.0
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}/"
        try:
            async with httpx.AsyncClient(timeout=timeout, verify=False) as client:  # noqa: S501 # nosec B501
                resp = await client.get(url, headers=headers, follow_redirects=False)
                cdn_name, indicators = _detect_cdn_markers(dict(resp.headers), body=resp.text)
                return {
                    "reachable": True,
                    "url": url,
                    "status_code": resp.status_code,
                    "title": _extract_title(resp.text),
                    "headers": dict(resp.headers),
                    "content_length": len(resp.content),
                    "body_snippet": resp.text[:400],
                    "cdn_name": cdn_name,
                    "cdn_indicators": indicators,
                }
        except Exception:  # noqa: BLE001
            logger.debug("Baseline fetch for %s failed", url)
            continue

    return {
        "reachable": False,
        "url": f"https://{domain}/",
        "status_code": None,
        "title": "",
        "headers": {},
        "content_length": 0,
        "body_snippet": "",
        "cdn_name": None,
        "cdn_indicators": [],
    }


async def _probe_candidate_ip(
    ip: str,
    domain: str,
    baseline: dict[str, Any],
) -> dict[str, Any] | None:
    """Probe candidate IP directly with Host header to determine if it is the backend origin."""
    headers = {
        "Host": domain,
        "User-Agent": _PROBE_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    timeout = 5.0

    # Probe HTTPS first, then fallback to HTTP
    for scheme in ("https", "http"):
        url = f"{scheme}://{ip}/"
        try:
            async with httpx.AsyncClient(timeout=timeout, verify=False) as client:  # noqa: S501 # nosec B501
                resp = await client.get(url, headers=headers, follow_redirects=False)
                resp_headers = dict(resp.headers)
                resp_title = _extract_title(resp.text)
                resp_cdn, _ = _detect_cdn_markers(resp_headers, body=resp.text)

                base_title = baseline.get("title") or ""
                base_status = baseline.get("status_code")
                base_cdn = baseline.get("cdn_name")

                matched_title = bool(base_title and base_title.lower() == resp_title.lower())
                status_matched = bool(base_status is not None and resp.status_code == base_status)
                cdn_bypassed = bool(base_cdn and not resp_cdn)

                # Check if it returned a standard generic error
                is_hosting_default = False
                lower_text = resp.text.lower()
                for bad_phrase in (
                    "direct ip access not allowed",
                    "fastly error: unknown domain",
                    "error 1003 direct ip access not allowed",
                    "403 forbidden - nginx",
                    "default web site page",
                ):
                    if bad_phrase in lower_text:
                        is_hosting_default = True
                        break

                confidence = "low"
                if matched_title and (cdn_bypassed or not resp_cdn):
                    confidence = "high"
                elif (
                    status_matched and not is_hosting_default and (cdn_bypassed or not resp_cdn)
                ) or matched_title:
                    confidence = "medium"

                is_confirmed = confidence in ("high", "medium") and not is_hosting_default
                return {
                    "ip": ip,
                    "scheme": scheme,
                    "url": url,
                    "status_code": resp.status_code,
                    "title": resp_title,
                    "content_length": len(resp.content),
                    "headers": resp_headers,
                    "cdn_name": resp_cdn,
                    "matched_title": matched_title,
                    "cdn_bypassed": cdn_bypassed,
                    "is_hosting_default": is_hosting_default,
                    "confidence": confidence,
                    "is_confirmed_origin": is_confirmed,
                }
        except Exception:  # noqa: BLE001
            logger.debug("Candidate probe for %s failed", url)
            continue

    return None


@function_tool(timeout=120, strict_mode=False)
async def discover_origin_ip(
    ctx: RunContextWrapper,
    target_domain: str,
    candidate_ips: list[str] | None = None,
    probe_limit: int = 15,
) -> str:
    """Autonomously discover backend origin server IPs to bypass edge CDN/WAF (Akamai/Cloudflare).

    Finds exposed origin servers via passive Certificate Transparency (crt.sh),
    standard origin subdomain resolution, and direct Host-header probing. If an origin
    is discovered, automatically registers an 'origin_ip_discovered' primitive and outputs
    bypass curl commands.

    Args:
        target_domain: Target domain or URL (e.g. 'example.com' or 'https://api.example.com').
        candidate_ips: Optional list of explicit IP addresses to probe against the target domain.
        probe_limit: Maximum candidate IPs to probe directly (default 15).
    """
    clean_domain = _clean_domain(target_domain)
    if not clean_domain:
        return json.dumps({"success": False, "error": "target_domain is required"})

    # 1. Baseline analysis of the frontline domain
    baseline = await _fetch_baseline(clean_domain)
    frontline_ips = await _resolve_ips(clean_domain)

    # 2. Gather candidate subdomains and IPs
    candidate_pool: set[str] = set()

    for cand in candidate_ips or []:
        cand_str = cand.strip()
        try:
            ipaddress.ip_address(cand_str)
            candidate_pool.add(cand_str)
        except ValueError:
            continue

    crtsh_subs = await _fetch_crtsh_subdomains(clean_domain)
    origin_keywords = (
        "origin",
        "direct",
        "backend",
        "dev",
        "staging",
        "api-origin",
        "mail",
        "cpanel",
        "vpn",
    )
    high_value_subs = [
        s for s in crtsh_subs if any(kw in s.split(".")[0] for kw in origin_keywords)
    ]

    standard_subs = [f"{prefix}.{clean_domain}" for prefix in _COMMON_ORIGIN_PREFIXES]
    all_candidate_subs = sorted(set(high_value_subs + standard_subs))

    sub_tasks = [_resolve_ips(sub) for sub in all_candidate_subs[:25]]
    resolved_lists = await asyncio.gather(*sub_tasks, return_exceptions=True)
    for res in resolved_lists:
        if isinstance(res, list):
            for ip in res:
                if ip not in frontline_ips:
                    candidate_pool.add(ip)

    # 3. Probe candidate IPs directly with Host header
    ips_to_probe = sorted(candidate_pool)[: max(1, min(probe_limit, 30))]
    probe_tasks = [_probe_candidate_ip(ip, clean_domain, baseline) for ip in ips_to_probe]
    probe_results = await asyncio.gather(*probe_tasks, return_exceptions=True)

    confirmed_origins: list[dict[str, Any]] = []
    all_probe_data: list[dict[str, Any]] = []

    for item in probe_results:
        if isinstance(item, dict):
            all_probe_data.append(item)
            if item.get("is_confirmed_origin"):
                confirmed_origins.append(item)

    confirmed_origins.sort(
        key=lambda x: 0 if x.get("confidence") == "high" else 1,
    )

    # 4. If confirmed origin discovered, record primitive and output bypass commands
    registered_primitives = []
    for origin in confirmed_origins:
        matched_ip = origin["ip"]
        cdn_label = baseline.get("cdn_name") or "CDN/WAF"
        desc = (
            f"Backend origin IP {matched_ip} for {clean_domain} "
            f"(confidence={origin['confidence']}). Bypasses edge {cdn_label}."
        )
        record_res = add_primitive(
            primitive_type="origin_ip_discovered",
            value=matched_ip,
            source_surface=origin["url"],
            description=desc,
        )
        registered_primitives.append({"ip": matched_ip, "primitive": record_res})

    best_origin = confirmed_origins[0]["ip"] if confirmed_origins else None
    if best_origin:
        set_target_origin_ip(clean_domain, best_origin)

    curl_command = (
        f"curl -k -H 'Host: {clean_domain}' https://{best_origin}/" if best_origin else None
    )
    metis_command = (
        f"metis -t https://{clean_domain} --origin-ip {best_origin}" if best_origin else None
    )

    guidance_msg = (
        f"Direct Origin IP {best_origin} discovered and dynamically activated for {clean_domain}! "
        f"All subsequent Caido proxy requests will connect directly to this backend origin IP "
        f"while preserving Host header and TLS SNI, bypassing edge WAF and bot defense completely."
        if best_origin
        else "No direct origin IP confirmed among candidates. Edge WAF enforces cloaking."
    )

    return json.dumps(
        {
            "success": True,
            "target_domain": clean_domain,
            "baseline": {
                "status_code": baseline.get("status_code"),
                "title": baseline.get("title"),
                "detected_cdn": baseline.get("cdn_name"),
                "cdn_indicators": baseline.get("cdn_indicators"),
                "frontline_ips": frontline_ips,
            },
            "candidate_ips_tested": len(ips_to_probe),
            "confirmed_origin_count": len(confirmed_origins),
            "confirmed_origins": confirmed_origins,
            "dynamic_routing_active": bool(best_origin),
            "routed_origin_ip": best_origin,
            "bypass_curl_command": curl_command,
            "bypass_metis_command": metis_command,
            "registered_primitives": registered_primitives,
            "guidance": guidance_msg,
        },
        ensure_ascii=False,
        indent=2,
    )


async def _execute_sandbox_browser_harvest(
    sandbox_session: Any,
    clean_url: str,
    wait_seconds: int,
) -> dict[str, str]:
    """Execute stealth headless browser automation script inside sandbox container."""
    script = f"""
import json, subprocess, sys, time

url = {json.dumps(clean_url)}
max_wait = max({int(wait_seconds)}, 8)

stealth_js = \"\"\"
try {{
    Object.defineProperty(navigator, 'webdriver', {{
        get: () => undefined,
        configurable: true
    }});
    if (!window.chrome) {{
        window.chrome = {{}};
    }}
    if (!window.chrome.runtime) {{
        window.chrome.runtime = {{
            connect: () => {{}},
            sendMessage: () => {{}}
        }};
    }}
    Object.defineProperty(navigator, 'languages', {{
        get: () => ['en-US', 'en'],
        configurable: true
    }});
    const _getParam = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function(p) {{
        if (p === 37445) return 'Google Inc. (NVIDIA)';
        if (p === 37446) return 'ANGLE (NVIDIA, GeForce RTX 3080 Direct3D11)';
        return _getParam.apply(this, arguments);
    }};
}} catch(e) {{}}
\"\"\"

try:
    subprocess.run(["agent-browser", "open", url], capture_output=True, timeout=30)
    subprocess.run(
        ["agent-browser", "wait", "--load", "networkidle"], capture_output=True, timeout=20
    )
    eval_proc = subprocess.Popen(
        ["agent-browser", "eval", "--stdin"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    eval_proc.communicate(input=stealth_js, timeout=10)

    # Physical interaction: scroll down and up
    subprocess.run(["agent-browser", "scroll", "down", "350"], capture_output=True, timeout=10)
    time.sleep(0.8)
    subprocess.run(["agent-browser", "scroll", "up", "150"], capture_output=True, timeout=10)

    # Hover over interactive element if present to generate pointer entropy
    try:
        snap = subprocess.run(
            ["agent-browser", "snapshot", "-i", "--json"],
            capture_output=True,
            timeout=10,
            text=True,
        )
        if snap.stdout and "@e1" in snap.stdout:
            subprocess.run(["agent-browser", "hover", "@e1"], capture_output=True, timeout=10)
    except Exception:
        pass

    # Polling loop with entropy micro-pulses until ~0~ or timeout
    start_time = time.time()
    last_cookies = []
    verified_clearance = False

    while time.time() - start_time < max_wait:
        subprocess.run(
            ["agent-browser", "state", "save", "/tmp/telemetry_state.json"],
            capture_output=True,
            timeout=15,
        )
        try:
            with open("/tmp/telemetry_state.json", "r", encoding="utf-8") as f:
                data = json.load(f)
            last_cookies = data.get("cookies", [])
        except Exception:
            last_cookies = []

        for c in last_cookies:
            if isinstance(c, dict) and c.get("name") == "_abck":
                val = str(c.get("value") or "")
                if "~0~" in val:
                    verified_clearance = True
                    break

        if verified_clearance:
            break

        time.sleep(1.2)
        subprocess.run(["agent-browser", "scroll", "down", "100"], capture_output=True, timeout=5)
        time.sleep(0.5)
        subprocess.run(["agent-browser", "scroll", "up", "100"], capture_output=True, timeout=5)

    print(json.dumps({{"ok": True, "cookies": last_cookies, "verified": verified_clearance}}))
except Exception as e:
    print(json.dumps({{"ok": False, "error": str(e)}}))
"""
    try:
        exec_res = await sandbox_session.exec("python3", "-c", script, timeout=60)
        if exec_res.ok():
            stdout = exec_res.stdout.decode("utf-8", errors="replace").strip()
            last_line = stdout.splitlines()[-1] if stdout else ""
            parsed = json.loads(last_line)
            if isinstance(parsed, dict) and parsed.get("ok"):
                return {
                    str(c["name"]): str(c["value"])
                    for c in parsed.get("cookies") or []
                    if isinstance(c, dict) and "name" in c and "value" in c
                }
    except Exception as exc:  # noqa: BLE001
        logger.debug("Sandbox browser telemetry harvesting failed: %s", exc)
    return {}


async def _harvest_cookies_from_http(clean_url: str) -> tuple[dict[str, str], bool, str]:
    """Fallback probe to inspect response Set-Cookie headers and challenge pages."""
    try:
        async with httpx.AsyncClient(timeout=8.0, verify=False) as client:  # noqa: S501 # nosec B501
            resp = await client.get(
                clean_url,
                headers={"User-Agent": _PROBE_USER_AGENT},
                follow_redirects=True,
            )
            cookies = dict(resp.cookies.items())
            body_lower = resp.text.lower()
            if "please complete the security check" in body_lower or "captcha" in body_lower:
                return cookies, True, "Human interactive CAPTCHA challenge detected"
            if "reference #" in body_lower and "access denied" in body_lower:
                return cookies, True, "Akamai Kona WAF block (Reference #18... Access Denied)"
            return cookies, False, ""
    except Exception as exc:  # noqa: BLE001
        logger.debug("HTTP fallback cookie inspection failed: %s", exc)
        return {}, False, ""


@function_tool(timeout=120, strict_mode=False)
async def harvest_browser_telemetry_cookies(
    ctx: RunContextWrapper,
    target_url: str,
    wait_seconds: int = 5,
    principal_name: str = "akamai_bypassed_session",
) -> str:
    """Harvest client-side telemetry cookies (_abck, bm_sz, cf_clearance) using browser automation.

    Solves client-side JavaScript bot challenges (Akamai Bot Manager sensor script,
    Cloudflare Turnstile, DataDome) and registers valid telemetry cookies into PrincipalVault
    to prevent 403 blocks during automated scans and replay testing.

    Args:
        target_url: Target URL requiring telemetry cookies (e.g. 'https://target.com/login').
        wait_seconds: Time to wait for sensor scripts to finish telemetry postback (default 5s).
        principal_name: Principal handle in PrincipalVault (default 'akamai_bypassed_session').
    """
    clean_url = target_url.strip()
    if not clean_url:
        return json.dumps({"success": False, "error": "target_url is required"})

    ctx_dict = ctx.context if isinstance(ctx.context, dict) else {}
    sandbox_session = ctx_dict.get("sandbox_session")

    harvested_cookies: dict[str, str] = {}
    requires_human_intervention = False
    intervention_reason = ""

    if sandbox_session is not None and hasattr(sandbox_session, "exec"):
        harvested_cookies = await _execute_sandbox_browser_harvest(
            sandbox_session, clean_url, wait_seconds
        )

    if not harvested_cookies:
        (
            harvested_cookies,
            requires_human_intervention,
            intervention_reason,
        ) = await _harvest_cookies_from_http(clean_url)

    is_valid_abck: bool | None = None
    if "_abck" in harvested_cookies:
        abck_val = harvested_cookies["_abck"]
        is_valid_abck = "~0~" in abck_val if ("~0~" in abck_val or "~-1~" in abck_val) else None

    vault_registered = False
    if harvested_cookies:
        notes_str = (
            f"Harvested telemetry cookies for {clean_url} "
            f"(valid_abck={is_valid_abck}, count={len(harvested_cookies)})"
        )
        add_principal(
            name=principal_name,
            role="admin",
            origin=clean_url,
            cookies=harvested_cookies,
            notes=notes_str,
        )
        domain_key = _clean_domain(clean_url)
        register_origin_clearance_cookies(domain_key, harvested_cookies)
        save_clearance(
            domain_or_url=domain_key,
            cookies=harvested_cookies,
            user_agent=_PROBE_USER_AGENT,
            provider="akamai_or_cloudflare",
        )
        vault_registered = True

    if is_valid_abck is True or "cf_clearance" in harvested_cookies:
        guidance_text = (
            "Valid Akamai/Cloudflare telemetry cookies captured and registered in PrincipalVault! "
            "Subsequent requests will automatically inherit these tokens."
        )
    elif requires_human_intervention:
        guidance_text = (
            "Interactive CAPTCHA detected. Call `wait_for_user` to prompt the operator to solve "
            "the verification in their browser or provide session cookies via -b / --cookie."
        )
    else:
        status_label = "pending (~-1~)" if is_valid_abck is False else "unconfirmed"
        guidance_text = f"Cookies harvested. Sensor verification state: {status_label}"

    return json.dumps(
        {
            "success": bool(harvested_cookies),
            "target_url": clean_url,
            "cookies_found": len(harvested_cookies),
            "telemetry_cookies": {
                k: v
                for k, v in harvested_cookies.items()
                if k.lower() in ("_abck", "bm_sz", "bm_sv", "ak_bmsc", "cf_clearance", "datadome")
            },
            "all_cookies": harvested_cookies,
            "is_abck_valid": is_valid_abck,
            "principal_registered": vault_registered,
            "principal_name": principal_name,
            "requires_human_intervention": requires_human_intervention,
            "intervention_reason": intervention_reason,
            "guidance": guidance_text,
        },
        ensure_ascii=False,
        indent=2,
    )
