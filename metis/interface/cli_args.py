"""Command-line argument parsing for the ``metis`` scan entrypoint."""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from pathlib import Path

from metis.config import apply_config_override
from metis.config.settings import DEFAULT_MAX_TURNS
from metis.core.paths import RUNS_DIR_NAME, run_dir_for, runtime_state_dir
from metis.interface.scan_setup import attach_workspace_mount, build_targets_info
from metis.interface.update_check import self_update
from metis.interface.utils import (
    check_mountable_dir,
    collect_local_sources,
    resolve_workspace_files,
    validate_config_file,
)
from metis.report.runs import list_run_summaries


# Severities ``--fail-on`` accepts, most severe first.
FAIL_ON_SEVERITIES = ("critical", "high", "medium", "low", "info")


def get_version() -> str:
    try:
        from importlib.metadata import version

        return version("metis-agent")
    except Exception:
        return "unknown"


def _positive_budget(value: str) -> float:
    try:
        budget = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid float value: {value!r}") from exc
    import math

    if not math.isfinite(budget) or budget <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than 0")
    return budget


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be an integer greater than 0")
    return parsed


def _parse_duration_string(value: str) -> float:
    """Parse a duration string like '30m', '2h', '1h30m', '90s', or seconds into float seconds."""
    import re

    cleaned = str(value or "").strip().lower()
    if not cleaned:
        raise argparse.ArgumentTypeError("duration cannot be empty")

    pattern = re.compile(
        r"^(?:(?P<days>\d+(?:\.\d+)?)\s*(?:d|days?))?\s*"
        r"(?:(?P<hours>\d+(?:\.\d+)?)\s*(?:h|hrs?|hours?))?\s*"
        r"(?:(?P<minutes>\d+(?:\.\d+)?)\s*(?:m|mins?|minutes?))?\s*"
        r"(?:(?P<seconds>\d+(?:\.\d+)?)\s*(?:s|secs?|seconds?))?$"
    )
    match = pattern.match(cleaned)
    total_seconds = 0.0
    if match and any(match.groupdict().values()):
        gd = match.groupdict()
        if gd.get("days"):
            total_seconds += float(gd["days"]) * 86400
        if gd.get("hours"):
            total_seconds += float(gd["hours"]) * 3600
        if gd.get("minutes"):
            total_seconds += float(gd["minutes"]) * 60
        if gd.get("seconds"):
            total_seconds += float(gd["seconds"])
    else:
        try:
            total_seconds = float(cleaned)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(
                f"invalid duration format {value!r}. Expected e.g. '30m', '2h', '1h30m', '90s'"
            ) from exc

    if total_seconds <= 0:
        raise argparse.ArgumentTypeError("duration must be greater than 0")
    return total_seconds


def parse_cli_headers(headers: list[str] | None) -> dict[str, str]:
    """Parse repeatable ``-H 'Name: Value'`` flags into a header dictionary."""
    result: dict[str, str] = {}
    if not headers:
        return result
    for item in headers:
        if not item or not item.strip():
            continue
        if ":" not in item:
            raise ValueError(f"invalid header format {item!r}; expected 'Header-Name: Value'")
        name, val = item.split(":", 1)
        clean_name = name.strip()
        if not clean_name:
            raise ValueError(f"empty header name in {item!r}")
        result[clean_name] = val.strip()
    return result


def parse_cli_cookies(cookies: list[str] | None) -> dict[str, str]:
    """Parse repeatable or semicolon-separated ``-b 'name=value'`` flags into cookies map."""
    result: dict[str, str] = {}
    if not cookies:
        return result
    for item in cookies:
        if not item or not item.strip():
            continue
        for raw_chunk in item.split(";"):
            clean_chunk = raw_chunk.strip()
            if not clean_chunk:
                continue
            if "=" not in clean_chunk:
                raise ValueError(f"invalid cookie format {clean_chunk!r}; expected 'name=value'")
            name, val = clean_chunk.split("=", 1)
            clean_name = name.strip()
            if not clean_name:
                raise ValueError(f"empty cookie name in {clean_chunk!r}")
            result[clean_name] = val.strip()
    return result


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Metis Multi-Agent Cybersecurity Penetration Testing Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Web application penetration test
  metis --target https://example.com

  # GitHub repository analysis
  metis --target https://github.com/user/repo
  metis --target git@github.com:user/repo.git

  # Local code analysis
  metis --target ./my-project

  # API spec test (OpenAPI/Swagger file or Postman collection export)
  metis --target ./openapi.yaml --target https://api.example.com
  metis --target ./collection.postman_collection.json

  # Postman collection pulled live by id (needs POSTMAN_API_KEY); optional environment
  metis --target postman://<collection-uuid> --target https://api.example.com
  metis --target "postman://<collection-uuid>?env=<environment-uuid>"

  # Domain penetration test
  metis --target example.com

  # IP address penetration test
  metis --target 192.168.1.42

  # Multiple targets (e.g., white-box testing with source and deployed app)
  metis --target https://github.com/user/repo --target https://example.com
  metis --target ./my-project --target https://staging.example.com --target https://prod.example.com

  # Targets from a file, one target per non-empty, non-comment line
  metis --target-list ./targets.txt

  # Custom instructions (inline)
  metis --target example.com --instruction "Focus on authentication vulnerabilities"

  # Custom instructions (from file)
  metis --target example.com --instruction-file ./instructions.txt
  metis --target https://app.com --instruction-file /path/to/detailed_instructions.md

  # Extra files placed in the sandbox workspace
  metis --target ./my-project --workspace-file ./wordlist.txt
  metis --target https://app.com --workspace-file ./openapi.yaml:specs/openapi.yaml

Metis Cloud:
  metis cloud login
  metis cloud scans start --source . --yes --wait
  metis cloud                      # list every cloud resource

  Run a pentest in Metis Cloud     https://app.metis.ai
  Try Metis Enterprise             https://metis.ai/demo
        """,
    )

    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"metis {get_version()}",
    )

    parser.add_argument(
        "--update",
        action="store_true",
        help="Update metis to the latest version and exit. Self-updates the "
        "standalone binary install; for pip/pipx/uv installs, prints the "
        "matching upgrade command instead.",
    )

    parser.add_argument(
        "-t",
        "--target",
        type=str,
        action="append",
        help="Target to test: URL, repository, local directory path, domain name, IP address, "
        "an API spec file (OpenAPI/Swagger .json/.yaml or a Postman collection export), or a "
        "Postman collection by id (postman://<collection-uuid>[?env=<environment-uuid>], needs "
        "POSTMAN_API_KEY). Local directories are mounted into the sandbox writable. "
        "Can be specified multiple times for multi-target scans. "
        "Fresh runs require --target or --target-list.",
    )
    parser.add_argument(
        "--target-list",
        type=str,
        action="append",
        metavar="PATH",
        help="Path to a file containing targets, one per non-empty, non-comment line. "
        "Can be specified multiple times and combined with --target.",
    )
    parser.add_argument(
        "--instruction",
        type=str,
        help="Custom instructions for the penetration test. This can be "
        "specific vulnerability types to focus on (e.g., 'Focus on IDOR and XSS'), "
        "testing approaches (e.g., 'Perform thorough authentication testing'), "
        "test credentials (e.g., 'Use the following credentials to access the app: "
        "admin:password123'), "
        "or areas of interest (e.g., 'Check login API endpoint for security issues').",
    )

    parser.add_argument(
        "--instruction-file",
        type=str,
        help="Path to a file containing detailed custom instructions for the penetration test. "
        "Use this option when you have lengthy or complex instructions saved in a file "
        "(e.g., '--instruction-file ./detailed_instructions.txt').",
    )

    parser.add_argument(
        "--workspace-file",
        type=str,
        action="append",
        metavar="PATH[:DEST]",
        help="Place a file from this machine into the sandbox workspace before the scan "
        "starts, for example a wordlist, an API specification, or notes. Repeat the option "
        "for more files. DEST is the path inside /workspace and defaults to the file name "
        "(for example '--workspace-file ./wordlist.txt:lists/wordlist.txt'). Metis copies "
        "the file into the sandbox, outside every target directory. The agent can edit the "
        "copy. The file on this machine does not change.",
    )

    parser.add_argument(
        "-H",
        "--header",
        dest="headers",
        type=str,
        action="append",
        metavar="HEADER:VALUE",
        help="Extra HTTP header to send with target requests (e.g. -H 'X-Akamai-Bypass: secret'). "
        "Can be specified multiple times.",
    )

    parser.add_argument(
        "-b",
        "--cookie",
        dest="cookies",
        type=str,
        action="append",
        metavar="NAME=VALUE",
        help="HTTP cookie to send with target requests (e.g. -b '_abck=...; bm_sz=...'). "
        "Can be specified multiple times or semicolon-separated.",
    )

    parser.add_argument(
        "--origin-ip",
        dest="origin_ip",
        type=str,
        metavar="IP",
        help="Backend origin server IP address. When set, bypasses edge CDN/WAF "
        "by routing requests directly to this IP with the target Host header.",
    )

    parser.add_argument(
        "--interactive-auth",
        action="store_true",
        dest="interactive_auth",
        help=(
            "Launch the interactive tri-profile browser gateway (User A, User B, Unauth) "
            "to manually authenticate through MFA/SSO/CAPTCHAs with automatic "
            "credential harvesting."
        ),
    )

    parser.add_argument(
        "--login-url",
        dest="login_url",
        type=str,
        default=None,
        metavar="URL",
        help="Optional explicit login URL for the interactive authentication gateway.",
    )

    parser.add_argument(
        "--novnc-port",
        dest="novnc_port",
        type=int,
        default=6080,
        metavar="PORT",
        help="Port to expose the interactive web desktop gateway on (default: 6080).",
    )

    parser.add_argument(
        "--oob-transport",
        dest="oob_transport",
        choices=["auto", "local", "interactsh"],
        default=None,
        help=(
            "Transport for Out-of-Band (OOB) callbacks: 'auto' (default: local for private "
            "targets, interactsh for remote targets), 'local', or 'interactsh'."
        ),
    )

    parser.add_argument(
        "-n",
        "--non-interactive",
        action="store_true",
        help=(
            "Run in non-interactive mode (no TUI, exits on completion). "
            "Default is interactive mode with TUI."
        ),
    )

    parser.add_argument(
        "--fail-on",
        dest="fail_on",
        type=str.lower,
        choices=FAIL_ON_SEVERITIES,
        default=None,
        metavar="SEVERITY",
        help=(
            "Headless mode only: exit 2 only when a finding is at or above this severity "
            "(critical, high, medium, low, info). Lower findings are still written to every "
            "report artifact. A finding with an unrecognized severity always counts. "
            "Default: any finding exits 2."
        ),
    )

    parser.add_argument(
        "-m",
        "--scan-mode",
        type=str,
        choices=["quick", "standard", "deep"],
        default="deep",
        help=(
            "Scan mode: "
            "'quick' for fast CI/CD checks, "
            "'standard' for routine testing, "
            "'deep' for thorough security reviews (default). "
            "Default: deep."
        ),
    )

    parser.add_argument(
        "--scope-mode",
        type=str,
        choices=["auto", "diff", "full"],
        default="auto",
        help=(
            "Scope mode for code targets: "
            "'auto' enables PR diff-scope in CI/headless runs, "
            "'diff' forces changed-files scope, "
            "'full' disables diff-scope."
        ),
    )

    parser.add_argument(
        "--diff-base",
        type=str,
        help=(
            "Target branch or commit to compare against (e.g., origin/main). "
            "Defaults to the repository's default branch."
        ),
    )

    parser.add_argument(
        "--config",
        type=str,
        help="Path to a custom config file (JSON) to use instead of ~/.metis/cli-config.json",
    )

    parser.add_argument(
        "--mcp-config",
        type=str,
        metavar="PATH",
        help="Path to an MCP servers JSON file to use instead of ~/.metis/mcp-servers.json.",
    )

    parser.add_argument(
        "--mcp-server",
        dest="mcp_server",
        action="append",
        metavar="NAME",
        help="Use only this MCP connection for the run, by its config name "
        "(repeatable). Every other configured connection is skipped.",
    )

    parser.add_argument(
        "--mcp-exclude",
        dest="mcp_exclude",
        action="append",
        metavar="NAME",
        help="Skip this MCP connection for the run, by its config name (repeatable).",
    )

    parser.add_argument(
        "--max-budget",
        "--max-budget-usd",
        dest="max_budget_usd",
        metavar="USD",
        type=_positive_budget,
        default=None,
        help=(
            "Maximum LLM cost in USD (> 0). The scan stops cleanly when this limit is reached. "
            "Graduated wrap-up warnings are sent to all agents as it is approached."
        ),
    )

    parser.add_argument(
        "--max-turns",
        dest="max_turns",
        metavar="N",
        type=_positive_int,
        default=DEFAULT_MAX_TURNS,
        help=(
            "Maximum turns per agent (> 0, default %(default)s). Each agent is force-stopped "
            "when it reaches this limit, with graduated wrap-up warnings as it is approached."
        ),
    )

    parser.add_argument(
        "--duration",
        "--min-duration",
        dest="hunt_duration",
        type=_parse_duration_string,
        default=None,
        metavar="DURATION",
        help=(
            "Target hunt duration (e.g. '30m', '2h', '1h30m', '90s', '4h'). "
            "When set, finish_scan is locked from completing until target duration has elapsed, "
            "forcing agents to progressively escalate through all attack phases and exploit chains."
        ),
    )

    parser.add_argument(
        "-r",
        "--resume",
        type=str,
        nargs="?",
        const="",
        metavar="RUN_NAME",
        help=(
            "Resume a prior scan by its run name (the dir under ./metis_runs/). "
            "Picks up the root + every non-terminal subagent's full LLM history "
            "and agent topology. Skips fresh run-name generation. Without a "
            "name, opens a picker of the prior runs."
        ),
    )

    parser.add_argument(
        "--web-worker",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    args = parser.parse_args()
    # Startup-resolved state lives alongside the parsed flags. The full schema
    # is established here so downstream code reads attributes directly.
    args.needs_setup = False
    args.resume_picker = False
    args.targets_info = []
    args.local_sources = []
    args.diff_scope = {"active": False}
    args.run_name = None
    args.custom_headers = {}
    args.custom_cookies = {}
    args.origin_ip = None
    args.interactive_auth = False
    args.login_url = None
    args.novnc_port = 6080
    args.oob_transport = getattr(args, "oob_transport", None)
    if args.oob_transport and "METIS_CALLBACK_TRANSPORT" not in os.environ:
        os.environ["METIS_CALLBACK_TRANSPORT"] = args.oob_transport

    env_duration = os.environ.get("METIS_HUNT_DURATION")
    if getattr(args, "hunt_duration", None) is not None:
        args.hunt_duration_seconds = args.hunt_duration
    elif env_duration:
        try:
            args.hunt_duration_seconds = _parse_duration_string(env_duration)
        except argparse.ArgumentTypeError:
            args.hunt_duration_seconds = None
    else:
        args.hunt_duration_seconds = None

    if args.config:
        apply_config_override(validate_config_file(args.config))

    if args.mcp_config:
        mcp_config_path = Path(args.mcp_config).expanduser()
        if not mcp_config_path.is_file():
            parser.error(f"--mcp-config file not found: {args.mcp_config}")
        # The MCP loader reads this env var as its config-path override, so
        # setting it here makes the flag win over the default location.
        os.environ["METIS_MCP_CONFIG"] = str(mcp_config_path)

    # The MCP loader reads these as its per-run include/exclude selection.
    if args.mcp_server:
        os.environ["METIS_MCP_ONLY"] = ",".join(args.mcp_server)
    if args.mcp_exclude:
        os.environ["METIS_MCP_EXCLUDE"] = ",".join(args.mcp_exclude)

    if args.update:
        sys.exit(0 if self_update() else 1)

    if args.fail_on and not args.non_interactive and terminal_attached():
        # Without a terminal main() switches to headless anyway, so the
        # flag is only out of place when the TUI would actually open.
        parser.error("--fail-on only applies to headless runs; add -n/--non-interactive.")

    if args.instruction and args.instruction_file:
        parser.error(
            "Cannot specify both --instruction and --instruction-file. Use one or the other."
        )

    if args.instruction_file:
        instruction_path = Path(args.instruction_file)
        try:
            with instruction_path.open(encoding="utf-8") as f:
                args.instruction = f.read().strip()
                if not args.instruction:
                    parser.error(f"Instruction file '{instruction_path}' is empty")
        except Exception as e:
            parser.error(f"Failed to read instruction file '{instruction_path}': {e}")

    try:
        args.workspace_files = resolve_workspace_files(getattr(args, "workspace_file", None))
    except ValueError as error:
        parser.error(f"--workspace-file: {error}")

    try:
        args.custom_headers = parse_cli_headers(getattr(args, "headers", None))
    except ValueError as error:
        parser.error(f"--header: {error}")

    try:
        args.custom_cookies = parse_cli_cookies(getattr(args, "cookies", None))
    except ValueError as error:
        parser.error(f"--cookie: {error}")

    if getattr(args, "origin_ip", None):
        clean_origin_ip = args.origin_ip.strip()
        try:
            ipaddress.ip_address(clean_origin_ip)
            args.origin_ip = clean_origin_ip
        except ValueError:
            parser.error(f"--origin-ip: invalid IP address '{args.origin_ip}'")
    else:
        args.origin_ip = None

    args.user_explicit_instruction = args.instruction if args.resume is not None else None
    # What the user actually asked for, kept apart from args.instruction because
    # prepare_run prepends the diff-scope preamble to that. This is the text the
    # transcript shows as their opening message.
    args.user_instruction = args.instruction or None

    if args.resume is not None:
        if args.target or args.target_list:
            parser.error(
                "Cannot combine --resume with --target/--target-list. "
                "--resume picks up where the prior run left off, including the "
                "original target list."
            )
        if not args.resume.strip():
            # A bare --resume: main() opens the inline picker of prior runs
            # before anything launches; headless has nobody to pick, so it
            # lists them.
            args.resume = None
            args.resume_picker = True
            if args.non_interactive:
                parser.error(resume_run_list_message("--resume needs a run name in headless mode."))
            if not list_run_summaries():
                parser.error(f"--resume: no runs in ./{RUNS_DIR_NAME} to resume")
            return args
        try:
            load_resume_state(args)
        except ResumeError as exc:
            parser.error(str(exc))
    else:
        if not args.target and not args.target_list:
            if args.non_interactive:
                parser.error(
                    "the following arguments are required: -t/--target or --target-list "
                    "(or use --resume <run_name> to continue a prior scan)"
                )
            # Interactive launch with no target: open the normal TUI on its
            # start screen, where the user gives a target or a bare prompt
            # before the scan starts.
            args.needs_setup = True
            return args

        try:
            build_targets_info(args)
        except ValueError as e:
            parser.error(str(e))

    return args


def terminal_attached() -> bool:
    """Whether the TUI can take over the terminal: a tty on both ends, not dumb."""
    if os.environ.get("TERM", "").strip().lower() == "dumb":
        return False
    return all(hasattr(stream, "isatty") and stream.isatty() for stream in (sys.stdin, sys.stdout))


class ResumeError(ValueError):
    """A prior run cannot be resumed as recorded; the message names why."""


def resume_run_list_message(lead: str) -> str:
    """``lead`` followed by the runs that ``--resume <name>`` would accept."""
    runs = list_run_summaries()
    if not runs:
        return f"{lead} There are no runs in ./{RUNS_DIR_NAME}."
    name_width = max(len(run.run_name) for run in runs)
    status_width = max(len(run.status) for run in runs)
    lines = [f"{lead} Runs in ./{RUNS_DIR_NAME}:"]
    lines.extend(
        f"  {run.run_name:<{name_width}}  {run.status:<{status_width}}  "
        f"{run.started_at[:19]:<19}  {run.target}".rstrip()
        for run in runs
    )
    return "\n".join(lines)


def load_resume_state(args: argparse.Namespace) -> None:
    """Populate ``args.targets_info`` and friends from a prior run's run.json.

    Raises :class:`ResumeError` when the run is missing, unreadable, or its
    recorded workspace is gone.
    """
    from metis.report.writer import read_run_record

    run_dir = run_dir_for(args.resume)
    state_path = run_dir / "run.json"
    if not state_path.exists():
        raise ResumeError(
            f"--resume {args.resume}: no such run "
            f"(missing {state_path}; remove --resume for a fresh start)"
        )
    try:
        state = read_run_record(run_dir)
    except (RuntimeError, TypeError) as exc:
        raise ResumeError(f"--resume {args.resume}: run.json unreadable: {exc}") from exc

    args.targets_info = state.get("targets_info") or []
    # A target-less run has no targets_info at all. It is driven by its
    # instruction, over a mounted working directory or over nothing when the
    # mount was declined, so either of those is enough to resume it.
    workspace_mount = state.get("workspace_mount") or None
    if not args.targets_info and not workspace_mount and not state.get("user_instruction"):
        raise ResumeError(f"--resume {args.resume}: run.json has no targets_info")

    for target in args.targets_info:
        if not isinstance(target, dict):
            continue
        details = target.get("details") or {}
        if target.get("type") == "local_code" and details.get("target_path"):
            try:
                check_mountable_dir(Path(details["target_path"]).expanduser())
            except ValueError as exc:
                raise ResumeError(f"--resume {args.resume}: {exc}") from exc
            continue
        if target.get("type") != "repository":
            continue
        cloned = details.get("cloned_repo_path")
        if not cloned:
            continue
        if not Path(cloned).expanduser().exists():
            raise ResumeError(
                f"--resume {args.resume}: cloned repo at {cloned} is missing. "
                f"It was deleted between runs. Pick a fresh --run-name to "
                f"re-clone, or restore the directory before resuming."
            )

    if args.instruction is None:
        args.instruction = state.get("instruction")
    if not getattr(args, "user_instruction", None):
        args.user_instruction = state.get("user_instruction") or None
    args.local_sources = collect_local_sources(args.targets_info)
    # Remount the workspace the run was started with. The user already confirmed
    # this directory, so the target mount guard does not apply to it; it only has
    # to still be there.
    args.workspace_mount = workspace_mount

    # Replace the workspace files the run started with, unless this resume names
    # its own. The persisted record is revalidated like a fresh flag, so an
    # edited run.json cannot widen what a resume places. A file deleted between
    # runs is dropped rather than fatal: it is context for the agent, not scope.
    if not getattr(args, "workspace_files", None):
        restored = [
            f"{source_path}:{workspace_path}"
            for workspace_file in state.get("workspace_files") or []
            if isinstance(workspace_file, dict)
            and (source_path := Path(str(workspace_file.get("source_path") or ""))).is_file()
            and (workspace_path := str(workspace_file.get("workspace_path") or ""))
        ]
        try:
            args.workspace_files = resolve_workspace_files(restored)
        except ValueError as error:
            raise ResumeError(f"--resume {args.resume}: invalid workspace file: {error}") from error
    if workspace_mount:
        if not Path(workspace_mount).expanduser().is_dir():
            raise ResumeError(
                f"--resume {args.resume}: the working directory {workspace_mount} "
                f"is missing. Restore it before resuming, or start a fresh run."
            )
        attach_workspace_mount(args)
    if state.get("diff_scope"):
        args.diff_scope = state.get("diff_scope")
    persisted_scan_mode = state.get("scan_mode")
    if persisted_scan_mode and args.scan_mode == "deep":
        args.scan_mode = persisted_scan_mode
    agents_path = runtime_state_dir(run_dir) / "agents.json"
    if not agents_path.exists():
        raise ResumeError(
            f"--resume {args.resume}: missing {agents_path}. The run was "
            f"persisted but never reached its first agent snapshot — "
            f"there's nothing to resume from. Pick a fresh --run-name "
            f"or remove --resume to start over with the same targets."
        )
