"""Deterministic AST & structural verifier for proposed white-box patches.

Inspired by DARPA AIxCC Cyber Reasoning Systems: before accepting a proposed
``fix_before`` -> ``fix_after`` remediation inside ``code_locations``, apply
the patch in memory against the workspace source file and verify that the
resulting file parses cleanly without syntax errors, merge-conflict markers,
or placeholder stubs.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Sequence


_CONFLICT_MARKER_RE = re.compile(r"^(?:<<<<<<<|=======|>>>>>>>)", re.MULTILINE)
_PLACEHOLDER_COMMENT_RE = re.compile(
    r"^\s*(?:#|//|/\*)\s*(?:TODO|FIXME)\b",
    re.IGNORECASE | re.MULTILINE,
)


def _leading_ws(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _replace_in_window(
    source_text: str,
    fix_before: str,
    fix_after: str,
    *,
    start_line: int | None,
    end_line: int | None,
) -> tuple[str | None, str]:
    """Replace ``fix_before`` with ``fix_after`` near ``start_line..end_line``.

    Returns ``(patched_text_or_None, indent_of_matched_line)``.
    """
    lines = source_text.splitlines(keepends=True)
    if start_line is not None and end_line is not None and 1 <= start_line <= len(lines):
        win_start = max(0, start_line - 6)
        win_end = min(len(lines), end_line + 5)
        prefix = "".join(lines[:win_start])
        window = "".join(lines[win_start:win_end])
        suffix = "".join(lines[win_end:])
        if fix_before in window:
            idx = window.index(fix_before)
            line_start = window.rfind("\n", 0, idx) + 1
            nl_pos = window.find("\n", line_start)
            matched_line = window[line_start : len(window) if nl_pos == -1 else nl_pos]
            patched_win = window.replace(fix_before, fix_after, 1)
            return prefix + patched_win + suffix, _leading_ws(matched_line)

    if fix_before in source_text:
        idx = source_text.index(fix_before)
        line_start = source_text.rfind("\n", 0, idx) + 1
        line_end = source_text.find("\n", line_start)
        matched_line = source_text[line_start : len(source_text) if line_end == -1 else line_end]
        return source_text.replace(fix_before, fix_after, 1), _leading_ws(matched_line)

    return None, ""


def _reindent_patch(fix_after: str, indent: str) -> str:
    if not indent:
        return fix_after
    out_lines: list[str] = []
    for raw_line in fix_after.splitlines(keepends=True):
        if raw_line.strip():
            out_lines.append(f"{indent}{raw_line.lstrip(' \t')}")
        else:
            out_lines.append(raw_line)
    return "".join(out_lines)


def _check_python_syntax(
    source_text: str,
    patched_text: str,
    *,
    fix_before: str,
    fix_after: str,
    indent: str,
    start_line: int | None,
    end_line: int | None,
    rel_file: str,
    index: int,
) -> str | None:
    try:
        ast.parse(source_text, filename=rel_file)
    except SyntaxError:
        # Do not reject patches on pre-existing invalid Python fixtures.
        return None

    try:
        ast.parse(patched_text, filename=rel_file)
    except SyntaxError as exc:
        if indent and "\n" not in fix_after and "\n" not in fix_before:
            reindented, _ = _replace_in_window(
                source_text,
                fix_before,
                _reindent_patch(fix_after, indent),
                start_line=start_line,
                end_line=end_line,
            )
            if reindented is not None:
                try:
                    ast.parse(reindented, filename=rel_file)
                except SyntaxError:
                    pass
                else:
                    return None
        return (
            f"code_locations[{index}] ({rel_file}): PATCH_SYNTAX_ERROR — applying "
            f"fix_after introduces a Python SyntaxError at line {exc.lineno}: {exc.msg}"
        )
    return None


def _check_json_syntax(
    source_text: str,
    patched_text: str,
    *,
    rel_file: str,
    index: int,
) -> str | None:
    try:
        json.loads(source_text)
    except json.JSONDecodeError:
        return None

    try:
        json.loads(patched_text)
    except json.JSONDecodeError as exc:
        return (
            f"code_locations[{index}] ({rel_file}): PATCH_SYNTAX_ERROR — applying "
            f"fix_after produces invalid JSON at line {exc.lineno}: {exc.msg}"
        )
    return None


def _load_patch_source(
    loc: dict[str, Any],
    rel_file: str,
    root: Path,
) -> tuple[Path, str, str, int | None, int | None] | None:
    """Resolve and read a target file when the location provides ``fix_before``."""
    fix_before = loc.get("fix_before")
    if not isinstance(fix_before, str) or not fix_before.strip():
        return None
    try:
        target_path = (root / rel_file).resolve()
        if not target_path.is_relative_to(root) or not target_path.is_file():
            return None
        source_text = target_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    start_line = loc.get("start_line") if isinstance(loc.get("start_line"), int) else None
    end_line = loc.get("end_line") if isinstance(loc.get("end_line"), int) else None
    return target_path, source_text, fix_before, start_line, end_line


def _check_patched_syntax(
    *,
    source_text: str,
    patched_text: str,
    fix_before: str,
    fix_after: str,
    indent: str,
    start_line: int | None,
    end_line: int | None,
    rel_file: str,
    suffix: str,
    index: int,
) -> str | None:
    """Run language-specific syntax checks on the candidate patched buffer."""
    if suffix == ".py":
        return _check_python_syntax(
            source_text,
            patched_text,
            fix_before=fix_before,
            fix_after=fix_after,
            indent=indent,
            start_line=start_line,
            end_line=end_line,
            rel_file=rel_file,
            index=index,
        )
    if suffix == ".json":
        return _check_json_syntax(source_text, patched_text, rel_file=rel_file, index=index)
    return None


def _verify_single_location(loc: Any, index: int, root: Path) -> str | None:
    """Validate one code_locations entry's fix_after/fix_before patch against workspace files."""
    if not isinstance(loc, dict):
        return None
    rel_file = str(loc.get("file") or "").strip().lstrip("./\\")
    fix_after = loc.get("fix_after")
    if not rel_file or not isinstance(fix_after, str) or not fix_after.strip():
        return None

    if _CONFLICT_MARKER_RE.search(fix_after) or _PLACEHOLDER_COMMENT_RE.search(fix_after):
        return (
            f"code_locations[{index}] ({rel_file}): PATCH_PLACEHOLDER_ERROR — fix_after "
            "contains merge-conflict markers or placeholder TODO/FIXME comments."
        )

    loaded = _load_patch_source(loc, rel_file, root)
    if loaded is None:
        return None
    target_path, source_text, fix_before, start_line, end_line = loaded

    patched_text, indent = _replace_in_window(
        source_text,
        fix_before,
        fix_after,
        start_line=start_line,
        end_line=end_line,
    )
    if patched_text is None:
        return None

    return _check_patched_syntax(
        source_text=source_text,
        patched_text=patched_text,
        fix_before=fix_before,
        fix_after=fix_after,
        indent=indent,
        start_line=start_line,
        end_line=end_line,
        rel_file=rel_file,
        suffix=target_path.suffix.lower(),
        index=index,
    )


def verify_proposed_patches(
    locations: Sequence[Any] | None,
    workspace_root: Path | str | None,
) -> list[str]:
    """Verify any ``fix_before``/``fix_after`` patches against files in ``workspace_root``.

    Returns a list of deterministic error messages (empty when all patches validate
    cleanly or when no workspace files apply).
    """
    if not locations or workspace_root is None:
        return []

    root = Path(workspace_root).resolve()
    if not root.is_dir():
        return []

    errors: list[str] = []
    for i, loc in enumerate(locations):
        err = _verify_single_location(loc, i, root)
        if err:
            errors.append(err)
    return errors
