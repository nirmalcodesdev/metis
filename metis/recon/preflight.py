"""Deterministic pre-flight workspace indexer for routes, auth guards, and sinks.

Runs a fast, zero-LLM static pass over a local repository to map HTTP entrypoints,
authentication/authorization decorators, and dangerous execution/data sinks before
agents spend turn budget on exploratory grep/find commands.
"""

from __future__ import annotations

import ast
import dataclasses
import re
from collections import deque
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
    r"\b(?:requireAuth|isAuthenticated|verifyToken|authenticate|checkPermission|ensureAdmin|authMiddleware|current_user)\b|"
    r"@PreAuthorize|@Secured|@RolesAllowed|@UseGuards|\[Authorize\b|LoginRequiredMixin"
    r")",
    re.IGNORECASE,
)

_CLASS_GUARD_RE = re.compile(
    r"(?:@UseGuards\s*\(|@PreAuthorize\s*\(|@Secured\s*\(|@RolesAllowed\s*\(|"
    r"\[Authorize\b|LoginRequiredMixin|permission_classes\s*=)",
    re.IGNORECASE,
)

_ROUTER_GUARD_RE = re.compile(
    r"(?:APIRouter\s*\([^)]*dependencies\s*=\s*\[[^\]]*Depends\(|"
    r"include_router\s*\([^)]*dependencies\s*=\s*\[[^\]]*Depends\(|"
    r"\b(?:app|router|api|group)\.(?:use|Use)\s*\([^)]*(?:auth|jwt|passport|protect|requireAuth|verifyToken|session)|"
    r"^permission_classes\s*=\s*\[[^\]]*IsAuthenticated)",
    re.IGNORECASE | re.MULTILINE | re.DOTALL,
)

_STATIC_LITERAL_ARG_RE = re.compile(
    r"\(\s*(?:(?:['\"][^'\"{}%$]*['\"]|\[\s*(?:['\"][^'\"{}%$]*['\"]\s*,?\s*)+\])\s*(?:,\s*(?:check|shell\s*=\s*False)[^)]*)?)?\s*\)\s*;?$"
)

_FUNC_DEF_RE = re.compile(
    r"(?:^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(|"
    r"^(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\(|"
    r"^(?:public|private|protected|internal)?\s*(?:static\s+)?(?:async\s+)?[\w<>\[\],\s]+\s+([A-Za-z_]\w*)\s*\(|"
    r"^func\s+(?:\([^)]+\)\s*)?([A-Za-z_]\w*)\s*\()"
)

_CALL_TOKEN_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")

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
    (
        "xss_and_client_dom_sink",
        "CWE-79",
        8,
        re.compile(
            r"\b(?:dangerouslySetInnerHTML|bypassSecurityTrust(?:Html|Script|Url|ResourceUrl)|"
            r"setHTMLUnsafe|parseHTMLUnsafe|createContextualFragment|"
            r"document\.write(?:ln)?|\.(?:innerHTML|outerHTML)\s*=|"
            r"mark_safe|\|\s*safe\b|HTMLResponse\s*\()"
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
    guard_scope: str = "none"
    handler_name: str | None = None


@dataclasses.dataclass(frozen=True)
class SinkEntry:
    """A discovered dangerous execution or data sink in source code."""

    file: str
    line: int
    category: str
    cwe: str
    severity_weight: int
    snippet: str
    enclosing_function: str | None = None
    is_tainted: bool = True
    call_chain: list[str] = dataclasses.field(default_factory=list)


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


def _extract_handler_name(lines: list[str], route_line_idx: int) -> str | None:
    """Return the handler function/method name defined right after ``route_line_idx``."""
    zero_idx = route_line_idx - 1
    for fwd in range(zero_idx, min(len(lines), zero_idx + 8)):
        cur = lines[fwd].strip()
        m = _FUNC_DEF_RE.match(cur)
        if m:
            for grp in m.groups():
                if grp:
                    return grp
    return None


def _check_receiver_guard(recv: str, file_text: str) -> tuple[bool, str] | None:
    """Check whether a named router receiver carries router-level auth guards."""
    escaped = re.escape(recv)
    decl_match = re.search(
        rf"\b{escaped}\s*=\s*APIRouter\s*\(([^)]*)\)",
        file_text,
        re.DOTALL,
    )
    if decl_match is not None:
        args_body = decl_match.group(1)
        if "Depends(" in args_body and "dependencies" in args_body:
            return True, "router"
        include_re = (
            rf"\binclude_router\s*\(\s*{escaped}\b"
            r"[^)]*dependencies\s*=\s*\[[^\]]*Depends\("
        )
        if re.search(include_re, file_text, re.DOTALL):
            return True, "router"
        return False, "none"
    use_re = (
        rf"\b{escaped}\.(?:use|Use)\s*\([^)]*"
        r"(?:auth|jwt|passport|protect|requireAuth|verifyToken|session)"
    )
    if re.search(use_re, file_text, re.IGNORECASE):
        return True, "router"
    return None


def _detect_guard_scope(
    lines: list[str],
    route_line_idx: int,
    window_text: str,
    file_text: str,
    route_line: str,
) -> tuple[bool, str]:
    """Classify auth guard detection as route, class, router, or none."""
    if _AUTH_GUARD_RE.search(window_text):
        return True, "route"

    # Class-level guard check (scan upward within 40 lines up to preceding class header).
    zero_idx = route_line_idx - 1
    class_start = max(0, zero_idx - 40)
    class_slice = "\n".join(lines[class_start:zero_idx])
    if _CLASS_GUARD_RE.search(class_slice):
        return True, "class"

    # Check router receiver name (e.g. `@admin_router.get(...)` or `adminRouter.post(...)`).
    recv_match = re.search(
        r"(?:@|\b)([A-Za-z_]\w*)\.(?:get|post|put|delete|patch|route|all)\s*\(",
        route_line,
        re.IGNORECASE,
    )
    if recv_match:
        guard = _check_receiver_guard(recv_match.group(1), file_text)
        if guard is not None:
            return guard

    if _ROUTER_GUARD_RE.search(file_text):
        return True, "router"

    return False, "none"


def _is_constant_literal_sink(line: str) -> bool:
    """Return True when a sink call receives only static string literals."""
    stripped = line.strip()
    if "shell=True" in stripped or "f'" in stripped or 'f"' in stripped or "${" in stripped:
        return False
    return bool(_STATIC_LITERAL_ARG_RE.search(stripped))


def _extract_routes_and_sinks_from_file(
    rel_file: str,
    lines: list[str],
    file_text: str = "",
) -> tuple[list[RouteEntry], list[SinkEntry]]:
    routes: list[RouteEntry] = []
    sinks: list[SinkEntry] = []
    full_text = file_text or "\n".join(lines)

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
                auth_detected, guard_scope = _detect_guard_scope(
                    lines, idx, window_text, full_text, line
                )
                has_obj_id = bool(_OBJECT_ID_PARAM_RE.search(route_path))
                handler_name = _extract_handler_name(lines, idx)
                routes.append(
                    RouteEntry(
                        file=rel_file,
                        line=idx,
                        method=method,
                        path=route_path,
                        auth_guard_detected=auth_detected,
                        has_object_id_param=has_obj_id,
                        guard_scope=guard_scope,
                        handler_name=handler_name,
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
                auth_detected, guard_scope = _detect_guard_scope(
                    lines, idx, window_text, full_text, line
                )
                has_obj_id = "[" in route_path and "]" in route_path
                routes.append(
                    RouteEntry(
                        file=rel_file,
                        line=idx,
                        method=method,
                        path=route_path,
                        auth_guard_detected=auth_detected,
                        has_object_id_param=has_obj_id,
                        guard_scope=guard_scope,
                        handler_name=method,
                    )
                )

        # Check dangerous sinks (skip purely static literal calls)
        for category, cwe, weight, sink_re in _SINK_PATTERNS:
            if sink_re.search(line):
                if category == "deserialization" and "yaml.load" in line and "SafeLoader" in line:
                    continue
                if _is_constant_literal_sink(line):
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


@dataclasses.dataclass(frozen=True)
class _FunctionSymbol:
    file: str
    name: str
    start_line: int
    end_line: int
    callees: frozenset[str]


def _extract_python_functions(rel_file: str, text: str) -> list[_FunctionSymbol]:
    try:
        tree = ast.parse(text, filename=rel_file)
    except SyntaxError:
        return []
    symbols: list[_FunctionSymbol] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            callees: set[str] = set()
            for child in ast.walk(node):
                if isinstance(child, ast.Call):
                    if isinstance(child.func, ast.Name):
                        callees.add(child.func.id)
                    elif isinstance(child.func, ast.Attribute):
                        callees.add(child.func.attr)
            symbols.append(
                _FunctionSymbol(
                    file=rel_file,
                    name=node.name,
                    start_line=node.lineno,
                    end_line=getattr(node, "end_lineno", None) or node.lineno,
                    callees=frozenset(callees),
                )
            )
    return symbols


def _extract_generic_functions(rel_file: str, lines: list[str]) -> list[_FunctionSymbol]:
    symbols: list[_FunctionSymbol] = []
    headers: list[tuple[str, int]] = []
    for idx, line in enumerate(lines, start=1):
        m = _FUNC_DEF_RE.match(line.strip())
        if m:
            fn_name = next((g for g in m.groups() if g), None)
            if fn_name:
                headers.append((fn_name, idx))
    for i, (fn_name, start_line) in enumerate(headers):
        end_line = (headers[i + 1][1] - 1) if i + 1 < len(headers) else len(lines)
        body_text = "\n".join(lines[start_line - 1 : end_line])
        callees = frozenset(_CALL_TOKEN_RE.findall(body_text)) - {fn_name}
        symbols.append(
            _FunctionSymbol(
                file=rel_file,
                name=fn_name,
                start_line=start_line,
                end_line=end_line,
                callees=callees,
            )
        )
    return symbols


def _extract_functions(rel_file: str, text: str, lines: list[str]) -> list[_FunctionSymbol]:
    if rel_file.endswith(".py"):
        py_syms = _extract_python_functions(rel_file, text)
        if py_syms:
            return py_syms
    return _extract_generic_functions(rel_file, lines)


def _trace_sink_call_chain(
    sink_category: str,
    enc_fn: _FunctionSymbol,
    routes_by_handler: dict[tuple[str, str], RouteEntry],
    callers_by_callee: dict[str, list[_FunctionSymbol]],
) -> list[str]:
    """Slice backward up to 3 hops from ``enc_fn`` to find a reaching HTTP route."""
    direct_route = routes_by_handler.get((enc_fn.file, enc_fn.name))
    if direct_route is not None:
        return [
            f"{direct_route.method} {direct_route.path} ({enc_fn.name})",
            sink_category,
        ]

    queue: deque[tuple[_FunctionSymbol, list[str]]] = deque([(enc_fn, [enc_fn.name])])
    visited = {(enc_fn.file, enc_fn.name)}
    while queue:
        cur_fn, path_names = queue.popleft()
        if len(path_names) >= 4:
            continue
        for caller in callers_by_callee.get(cur_fn.name, []):
            key = (caller.file, caller.name)
            if key in visited:
                continue
            visited.add(key)
            next_path = [caller.name, *path_names]
            caller_route = routes_by_handler.get(key)
            if caller_route is not None:
                return [
                    f"{caller_route.method} {caller_route.path} ({caller.name})",
                    *path_names,
                    sink_category,
                ]
            queue.append((caller, next_path))
    return [enc_fn.name, sink_category]


def _enrich_sinks_with_call_chains(
    routes: list[RouteEntry],
    sinks: list[SinkEntry],
    functions_by_file: dict[str, list[_FunctionSymbol]],
) -> list[SinkEntry]:
    """Map each sink to its enclosing function and slice backward to HTTP routes."""
    if not sinks or not functions_by_file:
        return sinks

    all_funcs = [fn for fns in functions_by_file.values() for fn in fns]
    known_names = {fn.name for fn in all_funcs}
    callers_by_callee: dict[str, list[_FunctionSymbol]] = {}
    for fn in all_funcs:
        for callee in fn.callees:
            if callee in known_names:
                callers_by_callee.setdefault(callee, []).append(fn)

    routes_by_handler = {(r.file, r.handler_name): r for r in routes if r.handler_name}

    enriched: list[SinkEntry] = []
    for sink in sinks:
        file_funcs = [
            fn
            for fn in functions_by_file.get(sink.file, [])
            if fn.start_line <= sink.line <= fn.end_line
        ]
        # Prefer innermost enclosing function if nested functions exist.
        enc_fn = min(file_funcs, key=lambda fn: fn.end_line - fn.start_line) if file_funcs else None
        if enc_fn is None:
            enriched.append(sink)
            continue

        chain = _trace_sink_call_chain(sink.category, enc_fn, routes_by_handler, callers_by_callee)
        enriched.append(
            dataclasses.replace(
                sink,
                enclosing_function=enc_fn.name,
                call_chain=chain,
            )
        )
    return enriched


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

    # 2. Prioritize sinks, boosting priority when reachable from an HTTP route
    for sink in sinks:
        in_route_file = sink.file in routes_by_file
        route_reachable = in_route_file or any(" /" in step for step in sink.call_chain)
        score = sink.severity_weight * 8 + (15 if route_reachable else 0)
        chain_note = f" Call chain: {' -> '.join(sink.call_chain)}." if sink.call_chain else ""
        seeds.append(
            HypothesisSeed(
                title=f"Potential {sink.category} sink ({sink.cwe}) in {sink.file}:{sink.line}",
                surface=f"{sink.file}:{sink.line}",
                cwe=sink.cwe,
                priority_score=min(99, score),
                rationale=(
                    f"Sink `{sink.snippet}` detected"
                    + (
                        " along an HTTP route path."
                        if route_reachable
                        else "; trace caller reachability from external inputs."
                    )
                    + chain_note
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
    functions_by_file: dict[str, list[_FunctionSymbol]] = {}

    for file_path in files:
        rel_file = file_path.relative_to(root).as_posix()
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        routes, sinks = _extract_routes_and_sinks_from_file(rel_file, lines, file_text=text)
        all_routes.extend(routes)
        all_sinks.extend(sinks)
        funcs = _extract_functions(rel_file, text, lines)
        if funcs:
            functions_by_file[rel_file] = funcs

    all_sinks = _enrich_sinks_with_call_chains(all_routes, all_sinks, functions_by_file)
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
            guard = (
                f"guarded:{route.guard_scope}" if route.auth_guard_detected else "NO_GUARD_DETECTED"
            )
            id_flag = " [ID_PARAM]" if route.has_object_id_param else ""
            parts.append(
                f"    - {route.method} {route.path} ({route.file}:{route.line}) [{guard}]{id_flag}"
            )
    if index.sinks:
        parts.append("  Discovered Dangerous Sinks (top entries):")
        for sink in index.sinks[:max_sinks]:
            chain_str = f" chain={' -> '.join(sink.call_chain)}" if sink.call_chain else ""
            parts.append(
                f"    - [{sink.cwe} / {sink.category}] "
                f"{sink.file}:{sink.line} -> `{sink.snippet}`{chain_str}"
            )
    if index.hypothesis_seeds:
        parts.append("  Top Prioritized Hypotheses:")
        parts.extend(
            f"    - [P={hyp.priority_score} | {hyp.cwe}] {hyp.title} ({hyp.file}:{hyp.line})"
            for hyp in index.hypothesis_seeds[:max_hypotheses]
        )
    return "\n".join(parts)
