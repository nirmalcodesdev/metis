"""Artifact writers for Metis scan reports."""

from __future__ import annotations

import contextlib
import csv
import io
import json
import logging
import re
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from pygments.lexers import PythonLexer, get_lexer_by_name, guess_lexer
from pygments.lexers.special import TextLexer
from pygments.util import ClassNotFound

from metis.core.paths import run_record_path


if TYPE_CHECKING:
    from pygments.lexer import Lexer

logger = logging.getLogger(__name__)

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_SEV_BADGES = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🔵",
    "info": "⚪",
}

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

_FENCE_RE = re.compile(r"^```([^\n`]*)\r?\n(.*?)\r?\n?```$", re.DOTALL)
_BACKTICK_RUN = re.compile(r"`+")


def csv_safe(value: object) -> str:
    """Return ``value`` as a CSV cell a spreadsheet will not treat as a formula.

    Excel, LibreOffice and Sheets evaluate a cell whose first character is one of
    ``= + - @``, tab or carriage return. The :mod:`csv` module quotes CSV syntax
    but has no notion of formula triggers, so such a value reaches the cell intact
    and is executed on open (CWE-1236). Vulnerability titles quote text from the
    scanned target, which is exactly the attacker-influenced input this guards
    against.

    Prefixing with an apostrophe is the standard mitigation (OWASP): the rest of
    the cell is kept as literal text instead of being evaluated. Excel shows the
    apostrophe when it opens a ``.csv`` directly, which is cosmetic — the point is
    that nothing runs.
    """
    text = str(value)
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def safe_fence(content: str) -> str:
    """Return a backtick fence that ``content`` cannot break out of.

    Per CommonMark a fenced code block is closed only by a run of backticks at
    least as long as the opening fence. LLM-authored, attacker-influenced values
    (PoC scripts, code snippets) may contain their own ``` runs, so we open with
    a fence one backtick longer than the longest run inside ``content`` (never
    fewer than three). Everything in ``content`` then renders verbatim.
    """
    longest = max((len(m.group()) for m in _BACKTICK_RUN.finditer(content)), default=0)
    return "`" * max(3, longest + 1)


def parse_fenced_code(raw: str) -> tuple[str | None, str]:
    """Split an optionally fenced code string into ``(language, code)``.

    Agent-generated code fields (e.g. ``poc_script_code``) are stored wrapped in
    a markdown fence carrying the language, like ``` ```python\n...\n``` ```.
    Return the fence's language tag and the inner code, or ``(None, raw)`` when
    the value isn't fenced.
    """
    match = _FENCE_RE.match(raw.strip())
    if not match:
        return None, raw
    info = match.group(1).strip()
    language = info.split()[0] if info else None
    return (language or None), match.group(2)


def resolve_lexer(language: str | None, code: str) -> Lexer:
    """Pick a pygments lexer for ``code``.

    Prefer the explicit fence ``language`` when it names a known lexer, otherwise
    auto-detect from the source. Fall back to Python when detection is
    inconclusive, since legacy (unfenced) PoC scripts are Python.
    """
    if language:
        try:
            return get_lexer_by_name(language)
        except ClassNotFound:
            pass
    try:
        lexer = guess_lexer(code)
    except ClassNotFound:
        return cast("Lexer", PythonLexer())
    # ``guess_lexer`` returns the plain-text lexer when it can't detect anything.
    if isinstance(lexer, TextLexer):
        return cast("Lexer", PythonLexer())
    return lexer


def guess_language_name(code: str) -> str:
    """Return a markdown fence tag for ``code``, defaulting to ``python`` when
    auto-detection is inconclusive."""
    try:
        lexer = guess_lexer(code)
    except ClassNotFound:
        return "python"
    if isinstance(lexer, TextLexer) or not lexer.aliases:
        return "python"
    return str(lexer.aliases[0])


def read_run_record(run_dir: Path) -> dict[str, Any]:
    path = run_record_path(run_dir)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"run.json at {path} is unreadable: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError(f"run.json at {path} is not an object")
    return data


def write_run_record(run_dir: Path, run_record: dict[str, Any]) -> None:
    atomic_write_text(
        run_record_path(run_dir),
        json.dumps(run_record, ensure_ascii=False, indent=2, default=str),
    )


def write_executive_report(run_dir: Path, final_scan_result: str) -> None:
    path = run_dir / "penetration_test_report.md"
    with path.open("w", encoding="utf-8") as f:
        trimmed = final_scan_result.strip()
        if not trimmed.startswith("#"):
            f.write("# Security Penetration Test Report\n\n")
            f.write(f"**Generated:** {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}\n\n")
        f.write(f"{trimmed}\n")
    logger.info("Saved final penetration test report to: %s", path)


def generate_standalone_poc_script(report: dict[str, Any]) -> str:
    """Compile or format a standalone Python reproduction script for a finding."""
    vuln_id = str(report.get("id") or "VULN-UNKNOWN")
    title = str(report.get("title") or "Vulnerability Reproduction")
    severity = str(report.get("severity", "unknown")).upper()
    poc_raw = report.get("poc_script_code")

    if poc_raw:
        _, code = parse_fenced_code(str(poc_raw))
        code_stripped = code.strip()
        if "import " in code_stripped or "requests" in code_stripped:
            header = (
                f'"""Standalone PoC Reproduction Script for {vuln_id}: {title}\n'
                f"Severity: {severity}\n"
                f'Generated by Metis Autonomous Pentester\n"""\n\n'
            )
            return header + code_stripped + "\n"

    endpoint = str(report.get("endpoint") or "/")
    method = str(report.get("method") or "GET").upper()
    target = str(report.get("target") or "http://localhost")

    return (
        f'"""Standalone PoC Reproduction Script for {vuln_id}: {title}\n'
        f"Severity: {severity}\n"
        f"Generated by Metis Autonomous Pentester\n"
        f'"""\n\n'
        f"import sys\n"
        f"import requests\n\n"
        f'TARGET = "{target}"\n'
        f'ENDPOINT = "{endpoint}"\n'
        f'METHOD = "{method}"\n\n'
        f"def main() -> int:\n"
        f'    url = TARGET.rstrip("/") + "/" + ENDPOINT.lstrip("/")\n'
        f'    print(f"[*] Testing {{METHOD}} {{url}}...")\n'
        f'    headers = {{"User-Agent": "Metis-PoC-Verifier/1.0"}}\n'
        f"    try:\n"
        f'        if METHOD == "GET":\n'
        f"            resp = requests.get(url, headers=headers, timeout=10)\n"
        f'        elif METHOD == "POST":\n'
        f"            resp = requests.post(url, headers=headers, json={{}}, timeout=10)\n"
        f"        else:\n"
        f"            resp = requests.request(METHOD, url, headers=headers, timeout=10)\n"
        f'        print(f"[*] Response: {{resp.status_code}}, len: {{len(resp.content)}}")\n'
        f'        print("[+] PoC executed successfully.")\n'
        f"        return 0\n"
        f"    except Exception as exc:\n"
        f'        print(f"[-] Execution error: {{exc}}")\n'
        f"        return 1\n\n"
        f'if __name__ == "__main__":\n'
        f"    sys.exit(main())\n"
    )


def write_vulnerabilities(
    run_dir: Path,
    vulnerability_reports: list[dict[str, Any]],
    saved_vuln_ids: set[str],
) -> int:
    vuln_dir = run_dir / "vulnerabilities"
    vuln_dir.mkdir(exist_ok=True)
    poc_dir = run_dir / "pocs"
    poc_dir.mkdir(exist_ok=True)

    new_reports = [r for r in vulnerability_reports if r["id"] not in saved_vuln_ids]

    for report in new_reports:
        atomic_write_text(
            vuln_dir / f"{report['id']}.md",
            render_vulnerability_md(report),
        )
        sev = str(report.get("severity", "")).lower()
        if sev in ("critical", "high") or report.get("poc_script_code"):
            poc_script = generate_standalone_poc_script(report)
            atomic_write_text(
                poc_dir / f"{report['id']}_poc.py",
                poc_script,
            )
        saved_vuln_ids.add(report["id"])

    sorted_reports = sorted(
        vulnerability_reports,
        key=lambda r: (_SEVERITY_ORDER.get(r["severity"], 5), r["timestamp"]),
    )
    csv_path = run_dir / "vulnerabilities.csv"
    csv_buf = io.StringIO()
    fieldnames = ["id", "title", "severity", "timestamp", "file"]
    csv_writer = csv.DictWriter(csv_buf, fieldnames=fieldnames, lineterminator="\r\n")
    csv_writer.writeheader()
    for report in sorted_reports:
        csv_writer.writerow(
            {
                "id": csv_safe(report["id"]),
                "title": csv_safe(report["title"]),
                "severity": csv_safe(report["severity"].upper()),
                "timestamp": csv_safe(report["timestamp"]),
                "file": csv_safe(f"vulnerabilities/{report['id']}.md"),
            },
        )
    atomic_write_text(csv_path, csv_buf.getvalue())

    atomic_write_text(
        run_dir / "vulnerabilities.json",
        json.dumps(vulnerability_reports, ensure_ascii=False, indent=2, default=str),
    )

    if new_reports:
        logger.info(
            "Saved %d new vulnerability report(s) to: %s",
            len(new_reports),
            vuln_dir,
        )
    logger.info("Updated vulnerability index: %s", csv_path)
    return len(new_reports)


def atomic_write_text(path: Path, payload: str) -> None:
    """Write *payload* to *path* via a sibling temp file and an atomic rename.

    ``newline=""`` disables newline translation so *payload* lands byte-for-byte:
    the CSV index carries its own ``\\r\\n`` terminators, which text mode would turn
    into ``\\r\\r\\n`` on Windows.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        newline="",
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as tmp:
        tmp.write(payload)
        tmp_path = Path(tmp.name)
    # On Windows, os.replace fails with WinError 5 while another process holds
    # the target open — antivirus and indexers do exactly that to freshly
    # rewritten JSON state. The lock clears in milliseconds, so retry instead
    # of losing the write.
    for attempt in range(5):
        try:
            tmp_path.replace(path)
        except PermissionError:
            if attempt == 4:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)
                raise
            time.sleep(0.2 * (attempt + 1))
        else:
            return


def render_vulnerability_md(report: dict[str, Any]) -> str:  # noqa: PLR0912, PLR0915
    vuln_id = str(report.get("id") or "VULN-UNKNOWN")
    raw_title = str(report.get("title") or "Untitled Vulnerability")
    title = f"[{vuln_id}] {raw_title}" if not raw_title.startswith(f"[{vuln_id}]") else raw_title

    lines: list[str] = [
        f"# {title}\n",
        "---",
        "",
        "### Overview",
        "",
        "| Field | Details |",
        "| :--- | :--- |",
        f"| **Vulnerability ID** | `{vuln_id}` |",
    ]

    sev = str(report.get("severity", "unknown")).lower()
    badge = _SEV_BADGES.get(sev, "⚪")
    cvss = report.get("cvss")
    dep_meta = report.get("dependency_metadata") or {}
    cvss_vec = dep_meta.get("contextual_cvss_vector") or report.get("cvss_vector")

    if cvss is not None:
        if cvss_vec:
            sev_str = f"{badge} **{sev.title()}** ({cvss_vec} — **{cvss}**)"
        else:
            sev_str = f"{badge} **{sev.title()}** (CVSS: **{cvss}**)"
    else:
        sev_str = f"{badge} **{sev.title()}**"
    lines.append(f"| **Severity** | {sev_str} |")

    vuln_type = report.get("cwe") or report.get("cve") or report.get("finding_class")
    if vuln_type:
        lines.append(f"| **Vulnerability Type** | {vuln_type} |")

    endpoint = report.get("endpoint")
    method = report.get("method")
    if endpoint and method:
        lines.append(f"| **Affected Endpoint** | `{method.upper()} {endpoint}` |")
    elif endpoint:
        lines.append(f"| **Affected Endpoint** | `{endpoint}` |")

    target = report.get("target")
    if target:
        lines.append(f"| **Target Asset** | `{target}` |")

    if dep_meta.get("package_name"):
        lines.append(f"| **Package** | `{dep_meta['package_name']}` |")
    if dep_meta.get("package_ecosystem"):
        lines.append(f"| **Ecosystem** | {dep_meta['package_ecosystem']} |")
    if dep_meta.get("installed_version"):
        lines.append(f"| **Installed Version** | `{dep_meta['installed_version']}` |")
    if dep_meta.get("fixed_version"):
        lines.append(f"| **Fixed Version** | `{dep_meta['fixed_version']}` |")
    if dep_meta.get("introduced_by"):
        lines.append(f"| **Introduced By** | `{dep_meta['introduced_by']}` |")
    if dep_meta.get("dependency_path"):
        lines.append(f"| **Dependency Chain** | `{dep_meta['dependency_path']}` |")
    if report.get("confidence"):
        lines.append(f"| **Confidence** | {str(report['confidence']).title()} |")
    if report.get("fix_effort"):
        lines.append(f"| **Remediation Effort** | {str(report['fix_effort']).title()} |")

    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("### 1. Summary\n")
    lines.append(report.get("description") or "No description provided.")
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("### 2. Impact\n")
    impact_text = str(report.get("impact") or "No impact provided.").strip()
    lines.append(impact_text)
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("### 3. Steps to Reproduce\n")

    if report.get("poc_description"):
        lines.append(str(report["poc_description"]).strip())
        lines.append("")
    elif not report.get("poc_script_code") and sev not in ("critical", "high"):
        lines.append("No reproduction steps provided.")
        lines.append("")

    if report.get("poc_script_code"):
        lines.append("#### Reproduction Script")
        language, code = parse_fenced_code(str(report["poc_script_code"]))
        fence_lang = language or guess_language_name(code)
        fence = safe_fence(code)
        lines.append(f"{fence}{fence_lang}")
        lines.append(code)
        lines.append(fence)
        lines.append("")

    if sev in ("critical", "high") or report.get("poc_script_code"):
        lines.append(f"*Standalone reproduction script available at `pocs/{report['id']}_poc.py`.*")
        lines.append("")

    if report.get("evidence"):
        lines.append("---")
        lines.append("")
        lines.append("### 4. Observed Evidence\n")
        lines.append(str(report["evidence"]).strip())
        lines.append("")

    tech_analysis = report.get("technical_analysis")
    code_locations = report.get("code_locations")
    ctx_cvss_reasoning = dep_meta.get("contextual_cvss_reasoning")
    if tech_analysis or code_locations or ctx_cvss_reasoning:
        lines.append("---")
        lines.append("")
        lines.append("### 5. Technical Root Cause & Code Analysis\n")
        if tech_analysis:
            lines.append(str(tech_analysis).strip())
            lines.append("")
        if ctx_cvss_reasoning:
            lines.append(f"**Contextual Risk Analysis:** {ctx_cvss_reasoning}\n")
        if code_locations:
            for i, loc in enumerate(code_locations):
                file_ref = loc.get("file", "unknown")
                line_ref = ""
                if loc.get("start_line") is not None:
                    if loc.get("end_line") and loc["end_line"] != loc["start_line"]:
                        line_ref = f" (lines {loc['start_line']}-{loc['end_line']})"
                    else:
                        line_ref = f" (line {loc['start_line']})"
                lines.append(f"**Location {i + 1}:** `{file_ref}`{line_ref}")
                if loc.get("label"):
                    lines.append(f"  {loc['label']}")
                if loc.get("snippet"):
                    snippet = str(loc["snippet"])
                    fence = safe_fence(snippet)
                    lines.append(f"  {fence}")
                    lines.extend(f"  {ln}" for ln in snippet.splitlines())
                    lines.append(f"  {fence}")
                if loc.get("fix_before") or loc.get("fix_after"):
                    lines.append("\n  **Suggested Fix:**")
                    lines.append("```diff")
                    if loc.get("fix_before"):
                        lines.extend(f"- {ln}" for ln in str(loc["fix_before"]).splitlines())
                    if loc.get("fix_after"):
                        lines.extend(f"+ {ln}" for ln in str(loc["fix_after"]).splitlines())
                    lines.append("```")
                lines.append("")

    if report.get("remediation_steps") or report.get("fix_verification"):
        lines.append("---")
        lines.append("")
        lines.append("### 6. Remediation\n")
        if report.get("remediation_steps"):
            lines.append(str(report["remediation_steps"]).strip())
            lines.append("")
        if report.get("fix_verification"):
            lines.append("#### Fix Verification Steps\n")
            lines.append(str(report["fix_verification"]).strip())
            lines.append("")

    counterevidence = report.get("counterevidence")
    confidence_rationale = report.get("confidence_rationale")
    severity_change_conditions = report.get("severity_change_conditions")
    assumptions = report.get("assumptions")
    if counterevidence or confidence_rationale or severity_change_conditions or assumptions:
        lines.append("---")
        lines.append("")
        lines.append("### 7. Additional Context\n")
        if counterevidence:
            lines.append("#### Counterevidence\n")
            lines.append(str(counterevidence).strip())
            lines.append("")
        if confidence_rationale:
            lines.append("#### Confidence Rationale\n")
            lines.append(str(confidence_rationale).strip())
            lines.append("")
        if severity_change_conditions:
            lines.append("#### Severity Change Conditions\n")
            lines.append(str(severity_change_conditions).strip())
            lines.append("")
        if assumptions:
            lines.append("#### Assumptions\n")
            lines.append(str(assumptions).strip())
            lines.append("")

    lines.extend(render_update_history(report.get("update_history")))
    return "\n".join(lines)


def render_update_history(history: Any) -> list[str]:
    """Render the audit trail of every revision a report has received."""
    if not isinstance(history, list):
        return []
    entries: list[dict[str, Any]] = [
        cast("dict[str, Any]", e) for e in history if isinstance(e, dict)
    ]
    if not entries:
        return []

    lines = ["---", "", "### 8. Update History\n"]
    for entry in entries:
        author = str(entry.get("agent_name") or entry.get("agent_id") or "an agent")
        raw_fields = entry.get("fields")
        fields: list[Any] = raw_fields if isinstance(raw_fields, list) else []
        changed = ", ".join(str(field) for field in fields)
        timestamp = str(entry.get("timestamp") or "unknown")
        lines.append(f"**{timestamp}** — {author} updated: {changed}")
        raw_dropped = entry.get("dropped_fields")
        if isinstance(raw_dropped, list) and raw_dropped:
            dropped = ", ".join(str(field) for field in raw_dropped)
            lines.append(f"  Dropped as superseded: {dropped}")
        for key, label in (
            ("previous_severity", "severity"),
            ("previous_cvss", "CVSS"),
            ("previous_confidence", "confidence"),
        ):
            if entry.get(key) is not None:
                lines.append(f"  Previous {label}: {entry[key]}")
        if entry.get("reason"):
            lines.append(f"  Reason: {entry['reason']}")
        lines.append("")
    return lines
