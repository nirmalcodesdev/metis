"""Attack-surface model: the scan's structured inventory of everything discovered.

Recon misses live in three places: sources never consulted, results that
evaporate into conversation text, and deltas nobody reconciles. This module
fixes the storage and reconciliation halves: every discovered surface — proxy
traffic, bootstrap probes, parsed API specs, agent recordings — lands in one
normalized, persisted model, and :func:`compute_surface_gaps` computes the
deltas (spec-declared endpoints never seen in traffic, untested parameters,
unmapped probe hits) that the finish gate and ``query_surface`` turn into
mandatory work.

The model mirrors the coverage/threat-model store conventions: a module-level
registry hydrated from the run's state directory at scan start, persisted on
write, and contributing applicability signals only while bound to a run.

Record families:

- ``routes``: every concrete ``METHOD + URL`` observed (proxy traffic, probes,
  sitemap entries), with the sources that reported it.
- ``spec_endpoints``: operations parsed from OpenAPI/Swagger contracts — the
  declared surface the scan is expected to exercise.
- ``probes``: deterministic bootstrap probe outcomes (status per URL).
- ``signals``: free-text recon observations worth promoting to the
  applicability mapper verbatim.
"""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from metis.report.writer import atomic_write_text


logger = logging.getLogger(__name__)

_DEFAULT_PORTS = {("http", 80), ("https", 443)}


def normalize_url(url: str) -> str:
    """Canonical form for union/dedup: lowercase host, default port dropped,
    trailing slash dropped (except root), query preserved."""
    url = str(url or "").strip()
    if not url:
        return ""
    if "://" not in url:
        url = f"http://{url}"
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    scheme = (parts.scheme or "http").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = host if port is None or (scheme, port) in _DEFAULT_PORTS else f"{host}:{port}"
    path = parts.path or "/"
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def route_key(method: str, url: str) -> str:
    """Stable key for a concrete observed request."""
    return f"{(method or 'GET').upper()} {normalize_url(url)}"


def spec_key(method: str, path: str) -> str:
    """Stable key for a declared spec operation."""
    path = "/" + (path or "").strip().lstrip("/")
    return f"{(method or 'GET').upper()} {path}"


def _segments(path: str) -> list[str]:
    return [seg for seg in (path or "").split("/") if seg]


def concrete_path_matches_template(concrete: str, template: str) -> bool:
    """True when a concrete request path exercises a declared spec template.

    ``/api/users/123`` matches ``/api/users/{{id}}``; static segments must be
    equal, dynamic segments (containing ``{``) match anything, and segment
    counts must agree.
    """
    cseg = _segments(concrete)
    tseg = _segments(template)
    if len(cseg) != len(tseg):
        return False
    for c, t in zip(cseg, tseg, strict=True):
        if "{" in t:
            continue
        if c != t:
            return False
    return True


class SurfaceModel:
    """The scan's structured inventory. All mutations are lock-guarded."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.routes: dict[str, dict[str, Any]] = {}
        self.spec_endpoints: dict[str, dict[str, Any]] = {}
        self.probes: list[dict[str, Any]] = []
        self.signals: list[str] = []

    # -- mutations ---------------------------------------------------------

    def record_route(
        self, method: str, url: str, source: str, exchange_ids: list[str] | None = None
    ) -> str:
        key = route_key(method, url)
        with self._lock:
            record = self.routes.setdefault(
                key,
                {"method": (method or "GET").upper(), "url": normalize_url(url), "sources": []},
            )
            if source and source not in record["sources"]:
                record["sources"].append(source)
            if exchange_ids:
                known = record.setdefault("exchange_ids", [])
                for eid in exchange_ids:
                    if eid not in known:
                        known.append(eid)
        return key

    def record_spec_endpoints(
        self, host: str, endpoints: Iterable[Mapping[str, Any]], source: str
    ) -> int:
        """Merge parsed spec operations; returns the number of new keys."""
        added = 0
        with self._lock:
            for endpoint in endpoints:
                key = spec_key(
                    str(endpoint.get("method") or "GET"), str(endpoint.get("path") or "")
                )
                if not endpoint.get("path") or key in self.spec_endpoints:
                    continue
                self.spec_endpoints[key] = {
                    "method": (endpoint.get("method") or "GET").upper(),
                    "path": str(endpoint["path"]),
                    "params": [str(p) for p in endpoint.get("params") or []],
                    "auth": bool(endpoint.get("auth")),
                    "host": host,
                    "source": source,
                }
                added += 1
        return added

    def record_probe(self, name: str, url: str, status: int | str, detail: str = "") -> None:
        with self._lock:
            self.probes.append(
                {"name": name, "url": normalize_url(url), "status": status, "detail": detail[:400]}
            )

    def record_signal(self, text: str) -> None:
        text = str(text or "").strip()
        if not text:
            return
        with self._lock:
            self.signals.append(text[:2000])

    # -- reads ---------------------------------------------------------------

    def route_paths_text(self) -> str:
        with self._lock:
            return " ".join(f"{rec['method']} {rec['url']}" for rec in self.routes.values())

    def spec_paths_text(self) -> str:
        with self._lock:
            return " ".join(
                f"{rec['method']} {rec['path']}" for rec in self.spec_endpoints.values()
            )

    def signal_texts(self) -> list[str]:
        with self._lock:
            texts = list(self.signals)
            texts.append(self.route_paths_text())
            texts.append(self.spec_paths_text())
            return [text for text in texts if text]

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "routes": {k: dict(v) for k, v in self.routes.items()},
                "spec_endpoints": {k: dict(v) for k, v in self.spec_endpoints.items()},
                "probes": [dict(p) for p in self.probes],
                "signals": list(self.signals),
            }

    def load_dict(self, data: Mapping[str, Any]) -> None:
        with self._lock:
            self.routes = {
                str(k): dict(v)
                for k, v in (data.get("routes") or {}).items()
                if isinstance(v, dict)
            }
            self.spec_endpoints = {
                str(k): dict(v)
                for k, v in (data.get("spec_endpoints") or {}).items()
                if isinstance(v, dict)
            }
            self.probes = [dict(p) for p in (data.get("probes") or []) if isinstance(p, dict)]
            self.signals = [str(s) for s in (data.get("signals") or [])]


# -- module-level run registry (mirrors coverage/hypotheses conventions) ------

_surface = SurfaceModel()
_surface_lock = threading.RLock()
_surface_path: Path | None = None


def surface_is_bound() -> bool:
    """True once the store is bound to this run via :func:`hydrate_surface_from_disk`.

    An unbound store is runtime residue, not scan knowledge — it must never
    feed applicability signals or gates.
    """
    return _surface_path is not None


def get_global_surface() -> SurfaceModel:
    return _surface


def hydrate_surface_from_disk(state_dir: Path) -> None:
    """Bind the store to this run's state dir and load whatever it already holds."""
    global _surface_path  # noqa: PLW0603
    _surface_path = Path(state_dir) / "attack_surface.json"
    with _surface_lock:
        _surface = SurfaceModel()
        if not _surface_path.exists():
            return
        try:
            data = json.loads(_surface_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            logger.warning("could not read %s; starting an empty surface model", _surface_path)
            return
        if isinstance(data, dict):
            _surface.load_dict(data)


def _persist() -> None:
    if _surface_path is None:
        return
    with _surface_lock:
        snapshot = json.dumps(_surface.snapshot(), default=str, ensure_ascii=False)
    try:
        atomic_write_text(_surface_path, snapshot)
    except OSError:
        logger.warning("could not persist %s", _surface_path, exc_info=True)


def persist_surface() -> None:
    """Flush the model to the run's state dir (no-op when unbound).

    Called at batch boundaries — bootstrap probes, sitemap syncs — rather than
    per route, so a crawl of hundreds of requests still costs one write.
    """
    _persist()


# -- spec parsing -------------------------------------------------------------


def parse_openapi_spec(raw_text: str) -> list[dict[str, Any]]:
    """Extract operations (method/path/params/auth) from an OpenAPI 3.x or
    Swagger 2.0 JSON/YAML document. Tolerant: anything unparseable yields []."""
    try:
        doc = json.loads(raw_text)
    except ValueError:
        try:
            doc = yaml.safe_load(raw_text)
        except yaml.YAMLError:
            return []
    if not isinstance(doc, Mapping):
        return []
    paths = doc.get("paths")
    if not isinstance(paths, Mapping):
        return []

    top_security = doc.get("security")
    endpoints: list[dict[str, Any]] = []
    for path, item in paths.items():
        if not isinstance(item, Mapping):
            continue
        shared_params = [
            str(p.get("name"))
            for p in item.get("parameters") or []
            if isinstance(p, Mapping) and p.get("name")
        ]
        for method, op in item.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete", "head", "options"}:
                continue
            op_map = op if isinstance(op, Mapping) else {}
            params = list(shared_params)
            params.extend(
                str(p["name"])
                for p in op_map.get("parameters") or []
                if isinstance(p, Mapping) and p.get("name")
            )
            auth = bool(op_map.get("security") or top_security)
            endpoints.append(
                {
                    "method": method.upper(),
                    "path": str(path),
                    "params": sorted(set(params)),
                    "auth": auth,
                }
            )
    return endpoints


# -- reconciliation ------------------------------------------------------------


def surface_gate_error(gaps: Mapping[str, Any]) -> str | None:
    """The finish-gate rejection for unreconciled surface gaps, or None."""
    missing = gaps.get("missing") or []
    if not missing:
        return None
    sample = "; ".join(f"{e['method']} {e['path']}" for e in missing[:12])
    return (
        "SURFACE_GAPS_INCOMPLETE: The attack-surface model holds "
        f"{gaps.get('total_spec', 0)} API-spec endpoint(s) but "
        f"{gaps.get('missing_count', 0)} were never seen in proxy traffic. Untested "
        "declared endpoints include: "
        f"{sample}. Dispatch testing for them (spec-first: load_skill "
        "api_spec_testing), or record explicit coverage for each one you "
        "intentionally skip. If the spec is out of scope, record that in "
        "coverage and call finish_scan with force=True."
    )


_HTTP_VERBS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})


def _parse_surface_item(item: tuple[str, str] | str) -> tuple[str | None, str, str]:
    """Return ``(method_or_None, normalized_path, raw_str)`` for a crawled or covered item."""
    if isinstance(item, tuple):
        raw_method, raw_url = item
        path = urlsplit(normalize_url(raw_url)).path if raw_url else ""
        # Preserve tuple caller behavior as method-agnostic unless method strings are used
        _ = raw_method
        return None, path, str(raw_url or "")

    text = str(item or "").strip()
    if not text:
        return None, "", ""
    parts = text.split(None, 1)
    method: str | None = None
    target = text
    if len(parts) == 2 and parts[0].upper() in _HTTP_VERBS:
        method = parts[0].upper()
        target = parts[1].strip()
    path = (
        urlsplit(normalize_url(target)).path
        if "://" in target
        else "/" + target.split("?", 1)[0].strip().lstrip("/")
    )
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    return method, path, text


def compute_surface_gaps(
    spec_endpoints: Mapping[str, Mapping[str, Any]],
    crawled: Iterable[tuple[str, str] | str],
    *,
    covered_surfaces: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Declared operations never exercised by any observed request or coverage entry.

    Supports both ``(method, url)`` pairs from proxy sitemap history and
    ``"METHOD /path"`` / ``"/path"`` strings, as well as explicit
    ``record_coverage`` surface strings in ``covered_surfaces``.
    """
    observed = [_parse_surface_item(entry) for entry in crawled if entry]
    covered_entries = [
        _parse_surface_item(surface) for surface in (covered_surfaces or ()) if surface
    ]
    all_observed = observed + covered_entries

    missing: list[dict[str, Any]] = []
    total = len(spec_endpoints)
    covered = 0
    for key, spec in spec_endpoints.items():
        template = str(spec.get("path") or "")
        spec_method = str(spec.get("method") or "GET").upper()
        hit = False
        if template:
            for obs_method, obs_path, obs_raw in all_observed:
                if (
                    obs_method is not None
                    and spec_method not in {"ANY", "*"}
                    and obs_method != spec_method
                ):
                    continue
                if obs_path and (
                    concrete_path_matches_template(obs_path, template)
                    or concrete_path_matches_template(template, obs_path)
                    or obs_path == template
                ):
                    hit = True
                    break
                if obs_raw and template in obs_raw:
                    hit = True
                    break
        if hit:
            covered += 1
        else:
            missing.append(
                {
                    "key": key,
                    "method": str(spec.get("method") or "GET"),
                    "path": template,
                    "params": list(spec.get("params") or []),
                    "auth": bool(spec.get("auth")),
                    "host": str(spec.get("host") or ""),
                }
            )
    return {
        "total_spec": total,
        "covered": covered,
        "missing_count": len(missing),
        "missing": missing,
    }
