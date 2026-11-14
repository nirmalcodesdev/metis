"""Deterministic bootstrap probes: the recon floor that always runs.

Before any agent spends a token, a bounded probe bundle hits the standard
discovery URLs of every web target — robots.txt, sitemap.xml, security.txt,
OpenAPI/Swagger candidates, api-docs, GraphiQL, an exposed .git — and feeds
whatever it finds into the attack-surface model.

Probes execute *inside the sandbox* with an explicit
``-x http://127.0.0.1:48080`` so every request travels through Caido and lands
in proxy history as replayable evidence; failures are tolerated per-probe and
never abort a scan. This is the code counterpart of what recon skills used to
merely suggest to the LLM.
"""

from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import urlsplit

from metis.recon.surface import (
    SurfaceModel,
    get_global_surface,
    parse_openapi_spec,
    persist_surface,
)


logger = logging.getLogger(__name__)

#: Standard discovery paths probed on every web target, in one shell pass.
PROBE_PATHS: tuple[str, ...] = (
    "robots.txt",
    "sitemap.xml",
    ".well-known/security.txt",
    "openapi.json",
    "swagger.json",
    "api-docs",
    "graphiql",
    ".git/HEAD",
)

#: Probe paths whose 200 bodies are parsed as OpenAPI/Swagger contracts.
SPEC_CANDIDATES = frozenset({"openapi.json", "swagger.json", "api-docs"})

_SKIP_TARGET_TYPES = frozenset({"local_code", "repository", "file", "diff"})
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
_ROBOTS_SITEMAP_RE = re.compile(r"^\s*Sitemap:\s*(\S+)", re.IGNORECASE | re.MULTILINE)


def _target_base_urls(targets: list[Any]) -> list[str]:
    """Extract probe-able base URLs from the scan's target descriptors."""
    bases: list[str] = []
    for target in targets:
        if not isinstance(target, dict):
            if isinstance(target, str) and "://" in target:
                bases.append(target)
            continue
        details = target.get("details") or {}
        if not isinstance(details, dict):
            details = {}
        if str(target.get("type") or "") in _SKIP_TARGET_TYPES:
            continue
        raw = (
            details.get("target_url")
            or details.get("domain")
            or details.get("url")
            or target.get("target")
            or ""
        )
        raw = str(raw).strip()
        if not raw:
            continue
        if "://" not in raw:
            raw = f"https://{raw}"
        if raw.startswith(("http://", "https://")):
            bases.append(raw.rstrip("/"))
    # Dedupe, preserve order.
    seen: set[str] = set()
    unique: list[str] = []
    for base in bases:
        if base not in seen:
            seen.add(base)
            unique.append(base)
    return unique


def build_probe_script(base_urls: list[str]) -> str:
    """One sh script probing every path on every base URL, through Caido."""
    urls: list[str] = []
    for base in base_urls:
        urls.extend(f"{base.rstrip('/')}/{path}" for path in PROBE_PATHS)
    quoted = " ".join(f'"{url}"' for url in urls)
    return (
        "for u in " + quoted + "\n"
        "do\n"
        '  code=$(curl -m 8 -sS -x http://127.0.0.1:48080 -o /tmp/.metis_probe.out '
        '-w "%{http_code}" "$u" 2>/dev/null)\n'
        '  echo "STATUS $code $u"\n'
        '  if [ "$code" = "200" ]; then\n'
        '    echo "BODY $u"\n'
        "    head -c 20000 /tmp/.metis_probe.out 2>/dev/null\n"
        "    echo\n"
        "  fi\n"
        "done\n"
    )


def parse_probe_output(stdout: str) -> list[dict[str, Any]]:
    """Parse ``STATUS/BODY`` probe output into per-URL outcomes."""
    outcomes: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    body_lines: list[str] = []

    def _flush() -> None:
        nonlocal current, body_lines
        if current is not None:
            current["body"] = "\n".join(body_lines)
            outcomes.append(current)
        current = None
        body_lines = []

    for line in (stdout or "").splitlines():
        if line.startswith("STATUS "):
            _flush()
            parts = line.split(" ", 2)
            status_raw = parts[1] if len(parts) > 1 else ""
            url = parts[2] if len(parts) > 2 else ""
            try:
                status: int | str = int(status_raw)
            except ValueError:
                status = status_raw
            current = {"status": status, "url": url}
        elif line.startswith("BODY "):
            # The following lines are the body of the most recent STATUS entry.
            body_lines = []
        elif current is not None:
            body_lines.append(line)
    _flush()
    return outcomes


def _probe_name(url: str) -> str:
    path = urlsplit(url).path or "/"
    return path.strip("/") or "/"


def _absorb_probe_outcome(model: SurfaceModel, outcome: dict[str, Any]) -> int:
    """Record one probe outcome (plus sitemap/robots routes); 1 when recorded."""
    url = str(outcome.get("url") or "")
    if not url:
        return 0
    raw_status = outcome.get("status")
    status: int | str = raw_status if isinstance(raw_status, (int, str)) else str(raw_status)
    body = str(outcome.get("body") or "")
    model.record_probe(_probe_name(url), url, status, body[:300] if body else "")
    if status != 200:
        return 1
    model.record_route("GET", url, "bootstrap_probe")
    tail = _probe_name(url).rsplit("/", 1)[-1].lower()
    if tail == "sitemap.xml":
        for loc in _LOC_RE.findall(body)[:200]:
            model.record_route("GET", loc, "bootstrap_sitemap")
    elif tail == "robots.txt":
        for loc in _ROBOTS_SITEMAP_RE.findall(body)[:20]:
            model.record_route("GET", loc, "bootstrap_robots")
    return 1


def _absorb_spec_body(model: SurfaceModel, outcome: dict[str, Any]) -> int:
    """Parse a 200 spec-candidate body into declared endpoints; returns the count."""
    url = str(outcome.get("url") or "")
    if not url or outcome.get("status") != 200:
        return 0
    tail = _probe_name(url).rsplit("/", 1)[-1].lower()
    if tail not in SPEC_CANDIDATES:
        return 0
    endpoints = parse_openapi_spec(str(outcome.get("body") or ""))
    if not endpoints:
        return 0
    host = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
    added = model.record_spec_endpoints(host, endpoints, source=url)
    if added:
        model.record_signal(f"API specification found at {url} ({added} declared operations)")
    return added


async def run_surface_probes(session: Any, targets: list[Any]) -> dict[str, Any]:
    """Run the probe bundle in the sandbox and merge results into the surface model.

    Returns a small summary; raises nothing the caller must handle beyond the
    session-level exceptions of ``session.exec``.
    """
    base_urls = _target_base_urls(targets)
    if not base_urls:
        return {"recorded": 0, "spec_endpoints": 0, "reason": "no web targets"}
    script = build_probe_script(base_urls)
    try:
        result = await session.exec("sh", "-c", script, timeout=180)
        stdout = result.stdout if isinstance(result.stdout, str) else ""
        ok = result.ok()
    except Exception:  # noqa: BLE001
        logger.debug("bootstrap probe exec failed", exc_info=True)
        return {"recorded": 0, "spec_endpoints": 0, "reason": "exec failed"}

    outcomes = parse_probe_output(stdout)
    model = get_global_surface()
    spec_added = 0
    recorded = 0
    for outcome in outcomes:
        recorded += _absorb_probe_outcome(model, outcome)
        spec_added += _absorb_spec_body(model, outcome)

    if not ok:
        logger.debug("bootstrap probes finished with a non-zero exit")
    if recorded:
        persist_surface()
    logger.info(
        "surface bootstrap probes: %d probed, %d spec endpoints added", recorded, spec_added
    )
    return {"recorded": recorded, "spec_endpoints": spec_added}
