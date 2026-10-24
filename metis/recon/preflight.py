"""Deterministic pre-flight workspace indexer for routes, auth guards, and sinks.

Runs a fast, zero-LLM static pass over a local repository to map HTTP entrypoints,
authentication/authorization decorators, and dangerous execution/data sinks before
agents spend turn budget on exploratory grep/find commands.
"""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path
from typing import Any


_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "dist",
        "build",
        "out",
        "target",
        "vendor",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        "coverage",
    }
)

_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".go",
        ".java",
        ".kt",
        ".rb",
        ".php",
    }
)

_MAX_FILE_BYTES = 512 * 1024  # 512 KiB

# Route patterns across Python, JS/TS, Go, Java/Spring
_ROUTE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "python_decorator",
        re.compile(
            r"@\s*[\w.]+\.(get|post|put|delete|patch|route)\s*\(\s*['\"]([^'\"]+)['\"]",
            re.IGNORECASE,
        ),
    ),
    (
        "django_path",
        re.compile(
            r"\b(?:re_)?path\s*\(\s*['\"]([^'\"]+)['\"]",
        ),
    ),
    (
        "express_router",
        re.compile(
            r"(?<![@\w])(?:app|router|server|api)\.(get|post|put|delete|patch|all)\s*\(\s*['\"`]([^'\"`]+)['\"`]",
            re.IGNORECASE,
        ),
    ),
    (
        "go_router",
        re.compile(
            r"\b(?:r|router|mux|http|e|group)\.(GET|POST|PUT|DELETE|PATCH|HandleFunc|Handle)\s*\(\s*\"([^\"]+)\"",
        ),
    ),
    (
        "spring_mapping",
        re.compile(
            r"@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?\"([^\"]+)\"",
        ),
    ),
)

_NEXT_APP_ROUTE_EXPORT_RE = re.compile(
    r"\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH)\b"
)

_AUTH_GUARD_RE = re.compile(
    r"(?:"
    r"@login_required|@permission_required|@requires_auth|@jwt_required|"
    r"Depends\(\s*[\w.]*(?:auth|user|admin|token|permission|role)[\w.]*\s*\)|"
    r"permission_classes\s*=|"
    r"\b(?:requireAuth|isAuthenticated|verifyToken|authenticate|checkPermission|ensureAdmin|authMiddleware)\b|"
    r"@PreAuthorize|@Secured|@RolesAllowed"
    r")",
    re.IGNORECASE,
)

_OBJECT_ID_PARAM_RE = re.compile(
    r"(?:\{[a-zA-Z0-9_]*(?:id|uuid|slug|key|user|account|org|tenant)[a-zA-Z0-9_]*\}|"
    r":[a-zA-Z0-9_]*(?:id|uuid|slug|key|user|account|org|tenant)[a-zA-Z0-9_]*|"
    r"<(?:int:|uuid:|str:|slug:)?[a-zA-Z0-9_]*(?:id|uuid|pk|slug)[a-zA-Z0-9_]*>)",
    re.IGNORECASE,
)

# Dangerous sink patterns: (category, cwe, severity_weight, regex)
_SINK_PATTERNS: tuple[tuple[str, str, int, re.Pattern[str]], ...] = (
    (
        "command_execution",
        "CWE-78",
        10,
        re.compile(
            r"\b(?:subprocess\.(?:run|Popen|call|check_output|check_call)|"
            r"os\.(?:system|popen|execv|execve|spawnv)|"
            r"child_process\.(?:exec|execSync|spawn|execFile)|"
            r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\s*\("
        ),
    ),
    (
        "code_evaluation",
        "CWE-94",
        9,
        re.compile(
            r"(?<![.\w])(?:eval|exec)\s*\(|new\s+Function\s*\(|\bvm\.runIn(?:New|This)?Context\s*\("
        ),
    ),
    (
        "deserialization",
        "CWE-502",
        9,
        re.compile(
            r"\b(?:pickle\.loads?|cPickle\.loads?|dill\.loads?|marshal\.loads?|"
            r"yaml\.(?:load|unsafe_load)\s*\(|jsonpickle\.decode|"
            r"unserialize\s*\(|ObjectInputStream|BinaryFormatter\.Deserialize)"
        ),
    ),
    (
        "template_injection",
        "CWE-1336",
        8,
        re.compile(
            r"\b(?:render_template_string|jinja2\.Template|Template\s*\([^)]*\)\.render|"
            r"mako\.template\.Template|ejs\.render|pug\.render)\s*\("
        ),
    ),
    (
        "sql_injection",
        "CWE-89",
        9,
        re.compile(
            r"(?:\.(?:execute|executemany|raw)\s*\(\s*(?:f['\"]|['\"].*?%\s*|['\"].*?\+\s*|"
            r"['\"].*?\.format\s*\())"
        ),
    ),
    (
        "ssrf_outbound_request",
        "CWE-918",
        7,
        re.compile(
            r"\b(?:requests\.(?:get|post|put|delete|request)|"
            r"httpx\.(?:get|post|AsyncClient)|"
            r"urllib\.request\.urlopen|aiohttp\.ClientSession)\s*\("
        ),
    ),
)


@dataclasses.dataclass(frozen=True)
class RouteEntry:
    """A discovered HTTP route/controller entrypoint."""

    file: str
    line: int
    method: str
    path: str
    auth_guard_detected: bool
    has_object_id_param: bool


@dataclasses.dataclass(frozen=True)
class SinkEntry:
    """A discovered dangerous execution or data sink in source code."""

    file: str
    line: int
    category: str
    cwe: str
    severity_weight: int
    snippet: str


@dataclasses.dataclass(frozen=True)
class HypothesisSeed:
    """A deterministically prioritized vulnerability hypothesis seeded from static structure."""

    title: str
    surface: str
    cwe: str
    priority_score: int
    rationale: str
    file: str
    line: int


@dataclasses.dataclass(frozen=True)
class WorkspaceIndex:
    """Structured pre-flight map of a repository workspace."""

    scanned_files: int
    routes: list[RouteEntry]
    sinks: list[SinkEntry]
    hypothesis_seeds: list[HypothesisSeed]

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanned_files": self.scanned_files,
            "routes": [dataclasses.asdict(r) for r in self.routes],
            "sinks": [dataclasses.asdict(s) for s in self.sinks],
            "hypothesis_seeds": [dataclasses.asdict(h) for h in self.hypothesis_seeds],
        }


def _iter_source_files(root: Path, max_files: int) -> list[Path]:
    collected: list[Path] = []
    if not root.is_dir():
        return collected
    for path in sorted(root.rglob("*")):
        if len(collected) >= max_files:
            break
        rel_parts = path.relative_to(root).parts
        if any(part in _IGNORED_DIRS or part.startswith(".") for part in rel_parts[:-1]):
            continue
        if not path.is_file():
            continue
        if path.suffix.lower() not in _SOURCE_EXTENSIONS:
            continue
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        collected.append(path)
    return collected


def _normalize_method(kind: str, raw_method: str) -> str:
    if kind == "django_path":
        return "ANY"
    m = raw_method.upper()
    if m in {"ROUTE", "HANDLEFUNC", "HANDLE", "REQUEST", "ALL"}:
        return "ANY"
    return m


def _route_handler_window(lines: list[str], route_line_idx: int) -> str:
    """Extract only the decorator stack and signature of the route at 1-based ``route_line_idx``."""
    zero_idx = route_line_idx - 1
    window: list[str] = []

    # Collect contiguous preceding decorator lines (@...) immediately above this route
    back = zero_idx - 1
    while back >= 0 and back >= zero_idx - 4:
        prev = lines[back].strip()
        if prev.startswith("@"):
            window.insert(0, prev)
            back -= 1
        else:
            break

    # Collect forward lines for this handler, stopping if another route decorator starts
    seen_def = False
    for fwd in range(zero_idx, min(len(lines), zero_idx + 8)):
        cur = lines[fwd].strip()
        is_next_route = (
            fwd > zero_idx
            and cur.startswith("@")
            and any(p.search(cur) for _, p in _ROUTE_PATTERNS)
        )
        if is_next_route:
            break
        if fwd > zero_idx and re.match(r"^(?:async\s+)?def\s+\w+", cur):
            if seen_def:
                break
            seen_def = True
        window.append(cur)

    return "\n".join(window)


def _extract_routes_and_sinks_from_file(
    rel_file: str,
    lines: list[str],
) -> tuple[list[RouteEntry], list[SinkEntry]]:
    routes: list[RouteEntry] = []
    sinks: list[SinkEntry] = []

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue

        # Check standard route patterns
        for kind, pattern in _ROUTE_PATTERNS:
            for match in pattern.finditer(line):
                if kind == "django_path":
                    method = "ANY"
                    route_path = match.group(1)
                else:
                    method = _normalize_method(kind, match.group(1))
                    route_path = match.group(2)
                window_text = _route_handler_window(lines, idx)
                auth_detected = bool(_AUTH_GUARD_RE.search(window_text))
                has_obj_id = bool(_OBJECT_ID_PARAM_RE.search(route_path))
                routes.append(
                    RouteEntry(
                        file=rel_file,
                        line=idx,
                        method=method,
                        path=route_path,
                        auth_guard_detected=auth_detected,
                        has_object_id_param=has_obj_id,
                    )
                )

        # Check Next.js App Router route.ts/js exports
        if rel_file.endswith(("route.ts", "route.js", "route.tsx", "route.jsx")):
            next_match = _NEXT_APP_ROUTE_EXPORT_RE.search(line)
            if next_match:
                method = next_match.group(1).upper()
                route_path = "/" + "/".join(Path(rel_file).parts[:-1])
                win_start = max(0, idx - 2)
                win_end = min(len(lines), idx + 15)
                window_text = "\n".join(lines[win_start:win_end])
                auth_detected = bool(_AUTH_GUARD_RE.search(window_text))
                has_obj_id = "[" in route_path and "]" in route_path
                routes.append(
                    RouteEntry(
                        file=rel_file,
                        line=idx,
                        method=method,
                        path=route_path,
                        auth_guard_detected=auth_detected,
                        has_object_id_param=has_obj_id,
                    )
                )

        # Check dangerous sinks
        for category, cwe, weight, sink_re in _SINK_PATTERNS:
            if sink_re.search(line):
                # Skip safe yaml.load with SafeLoader
                if category == "deserialization" and "yaml.load" in line and "SafeLoader" in line:
                    continue
                sinks.append(
                    SinkEntry(
                        file=rel_file,
                        line=idx,
                        category=category,
                        cwe=cwe,
                        severity_weight=weight,
                        snippet=stripped[:160],
                    )
                )

    return routes, sinks


def _generate_hypothesis_seeds(
    routes: list[RouteEntry],
    sinks: list[SinkEntry],
) -> list[HypothesisSeed]:
    seeds: list[HypothesisSeed] = []
    routes_by_file: dict[str, list[RouteEntry]] = {}
    for route in routes:
        routes_by_file.setdefault(route.file, []).append(route)

    # 1. Flag routes in files where some routes have auth guards and others do not
    for file_path, file_routes in routes_by_file.items():
        any_guarded = any(r.auth_guard_detected for r in file_routes)
        for route in file_routes:
            is_mutating = route.method in {"POST", "PUT", "PATCH", "DELETE", "ANY"}
            if not route.auth_guard_detected and (any_guarded or is_mutating):
                score = 85 if (any_guarded and is_mutating) else (75 if is_mutating else 65)
                seeds.append(
                    HypothesisSeed(
                        title=(
                            f"Missing authentication/authorization on {route.method} {route.path}"
                        ),
                        surface=f"{route.method} {route.path}",
                        cwe="CWE-862",
                        priority_score=score,
                        rationale=(
                            "Route handler has no adjacent auth guard decorator/middleware"
                            + (
                                " while sibling routes in the same file enforce auth."
                                if any_guarded
                                else " on a state-changing method."
                            )
                        ),
                        file=file_path,
                        line=route.line,
                    )
                )
            if route.has_object_id_param:
                seeds.append(
                    HypothesisSeed(
                        title=(
                            f"Object-level authorization (IDOR/BOLA) on {route.method} {route.path}"
                        ),
                        surface=f"{route.method} {route.path}",
                        cwe="CWE-639",
                        priority_score=80 if is_mutating else 72,
                        rationale=(
                            f"Route accepts an object reference parameter in '{route.path}'; "
                            "verify ownership/tenant binding across two distinct principals."
                        ),
                        file=file_path,
                        line=route.line,
                    )
                )

    # 2. Prioritize sinks, boosting priority when located in a file that also defines HTTP routes
    for sink in sinks:
        in_route_file = sink.file in routes_by_file
        score = sink.severity_weight * 8 + (15 if in_route_file else 0)
        seeds.append(
            HypothesisSeed(
                title=f"Potential {sink.category} sink ({sink.cwe}) in {sink.file}:{sink.line}",
                surface=f"{sink.file}:{sink.line}",
                cwe=sink.cwe,
                priority_score=min(99, score),
                rationale=(
                    f"Sink `{sink.snippet}` detected"
                    + (
                        " inside an HTTP route module."
                        if in_route_file
                        else "; trace caller reachability from external inputs."
                    )
                ),
                file=sink.file,
                line=sink.line,
            )
        )

    seeds.sort(key=lambda h: (-h.priority_score, h.file, h.line))
    return seeds


def index_workspace(
    workspace_path: Path | str,
    *,
    max_files: int = 2000,
) -> WorkspaceIndex:
    """Scan a workspace directory and build a deterministic index of routes and sinks."""
    root = Path(workspace_path)
    files = _iter_source_files(root, max_files=max_files)
    all_routes: list[RouteEntry] = []
    all_sinks: list[SinkEntry] = []

    for file_path in files:
        rel_file = file_path.relative_to(root).as_posix()
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        routes, sinks = _extract_routes_and_sinks_from_file(rel_file, lines)
        all_routes.extend(routes)
        all_sinks.extend(sinks)

    seeds = _generate_hypothesis_seeds(all_routes, all_sinks)
    return WorkspaceIndex(
        scanned_files=len(files),
        routes=all_routes,
        sinks=all_sinks,
        hypothesis_seeds=seeds,
    )


def format_preflight_summary(
    index: WorkspaceIndex,
    *,
    max_routes: int = 15,
    max_sinks: int = 15,
    max_hypotheses: int = 10,
) -> str:
    """Format a compact Markdown summary of the pre-flight index for agent context."""
    if index.scanned_files == 0 or (not index.routes and not index.sinks):
        return ""

    parts: list[str] = [
        f"Pre-Flight Static Index ({index.scanned_files} source files scanned, "
        f"{len(index.routes)} route(s), {len(index.sinks)} sink(s)):"
    ]
    if index.routes:
        parts.append("  Discovered HTTP Routes (top entries):")
        for route in index.routes[:max_routes]:
            guard = "guarded" if route.auth_guard_detected else "NO_GUARD_DETECTED"
            id_flag = " [ID_PARAM]" if route.has_object_id_param else ""
            parts.append(
                f"    - {route.method} {route.path} ({route.file}:{route.line}) [{guard}]{id_flag}"
            )
    if index.sinks:
        parts.append("  Discovered Dangerous Sinks (top entries):")
        parts.extend(
            f"    - [{sink.cwe} / {sink.category}] {sink.file}:{sink.line} -> `{sink.snippet}`"
            for sink in index.sinks[:max_sinks]
        )
    if index.hypothesis_seeds:
        parts.append("  Top Prioritized Hypotheses:")
        parts.extend(
            f"    - [P={hyp.priority_score} | {hyp.cwe}] {hyp.title} ({hyp.file}:{hyp.line})"
            for hyp in index.hypothesis_seeds[:max_hypotheses]
        )
    return "\n".join(parts)
