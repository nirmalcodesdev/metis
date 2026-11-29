"""``metis web`` — initialise and run the self-hosted console gateway."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from rich.console import Console

from metis.interface.web.auth import AuthError, count_users, create_user
from metis.interface.web.backup import BackupError, create_backup, restore_backup
from metis.interface.web.db import connect, migrate
from metis.interface.web.runs import RunManager
from metis.interface.web.server import serve


DEFAULT_PORT = 8787


def run_web(argv: list[str]) -> int:
    """Entry point for ``metis web [init|backup|restore]``."""
    if argv and argv[0] == "init":
        return _run_init(argv[1:])
    if argv and argv[0] == "backup":
        return _run_backup(argv[1:])
    if argv and argv[0] == "restore":
        return _run_restore(argv[1:])
    return _run_serve(argv)


def _data_dir(raw: str | None) -> Path:
    if raw:
        return Path(raw).expanduser().resolve()
    from_env = os.environ.get("METIS_WEB_DATA", "").strip()
    if from_env:
        return Path(from_env).expanduser().resolve()
    return Path.home() / ".metis" / "console"


def _read_password(*, from_stdin: bool) -> str:
    if from_stdin or not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\n")
    first = getpass.getpass("Password: ")
    second = getpass.getpass("Repeat password: ")
    if first != second:
        raise ValueError("passwords do not match")
    return first


def _run_init(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="metis web init",
        description="Create the console database and the first owner account.",
    )
    parser.add_argument("--data-dir", default=None, help="Console data directory.")
    parser.add_argument("--email", default=None, help="Owner email address.")
    parser.add_argument("--name", default="", help="Owner display name.")
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read the password from standard input instead of prompting.",
    )
    args = parser.parse_args(argv)
    console = Console()

    data_dir = _data_dir(args.data_dir)
    db_path = data_dir / "console.db"
    connection = connect(db_path)
    try:
        migrate(connection)
        if count_users(connection) > 0:
            console.print(f"[bold red]Already initialised:[/] {db_path} has accounts.")
            return 1

        email = args.email or input("Owner email: ").strip()
        try:
            password = _read_password(from_stdin=args.password_stdin)
        except ValueError as exc:
            console.print(f"[bold red]{exc}[/]")
            return 2
        try:
            user = create_user(
                connection,
                email=email,
                password=password,
                display_name=args.name,
                role="owner",
            )
        except (ValueError, AuthError) as exc:
            console.print(f"[bold red]{exc}[/]")
            return 2
    finally:
        connection.close()

    console.print(f"[green]Console initialised[/] at [bold]{data_dir}[/]")
    console.print(f"Owner: {user.email} ({user.role})")
    console.print("Start it with: [cyan]metis web --data-dir " + str(data_dir) + "[/]")
    return 0


def _run_backup(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="metis web backup", description="Archive the console database and key."
    )
    parser.add_argument("--data-dir", default=None, help="Console data directory.")
    parser.add_argument("--out", required=True, help="Destination .tar.gz path.")
    args = parser.parse_args(argv)
    data_dir = _data_dir(args.data_dir)
    try:
        info = create_backup(data_dir, Path(args.out).expanduser().resolve())
    except BackupError as exc:
        Console().print(f"[bold red]{exc}[/]")
        return 1
    Console().print(
        f"[green]Backup written[/] {args.out} (schema v{info.schema}, "
        f"key={'yes' if info.has_key else 'no'}, {info.run_dirs} run dir(s) not copied)"
    )
    return 0


def _run_restore(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="metis web restore", description="Restore a console backup into a data directory."
    )
    parser.add_argument("--data-dir", default=None, help="Console data directory.")
    parser.add_argument("--from", dest="source", required=True, help="Archive to restore.")
    args = parser.parse_args(argv)
    data_dir = _data_dir(args.data_dir)
    try:
        info = restore_backup(Path(args.source).expanduser().resolve(), data_dir)
    except BackupError as exc:
        Console().print(f"[bold red]{exc}[/]")
        return 1
    Console().print(
        f"[green]Restored[/] into {data_dir} (schema v{info.schema}, "
        f"key={'yes' if info.has_key else 'no'})"
    )
    return 0


def _run_serve(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="metis web",
        description="Serve the self-hosted Metis console.",
    )
    parser.add_argument("--data-dir", default=None, help="Console data directory.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    parser.add_argument(
        "--port", type=int, default=DEFAULT_PORT, help=f"Port (default: {DEFAULT_PORT})."
    )
    parser.add_argument(
        "--max-concurrent",
        type=int,
        default=4,
        help="How many scans may run at once (default: 4).",
    )
    parser.add_argument(
        "--secure-cookies",
        action="store_true",
        help="Mark cookies Secure; use when TLS terminates in front of the gateway.",
    )
    parser.add_argument(
        "--browser-base-domain",
        default=None,
        help=(
            "Serve each run's browser desktop on <ticket>.b.<domain>; omit to use "
            "the gateway's own /b/<ticket>/ path."
        ),
    )
    args = parser.parse_args(argv)
    console = Console()

    data_dir = _data_dir(args.data_dir)
    db_path = data_dir / "console.db"
    if not db_path.is_file():
        console.print(
            f"[bold red]No console database at[/] {db_path}\n"
            "Create one with: [cyan]metis web init[/]"
        )
        return 1

    httpd = serve(
        db_path=db_path,
        host=args.host,
        port=args.port,
        secure_cookie=args.secure_cookies,
        runs=RunManager(data_dir=data_dir, max_concurrent=args.max_concurrent),
        browser_base_domain=args.browser_base_domain or os.environ.get("METIS_BROWSER_BASE_DOMAIN"),
    )
    host = str(httpd.server_address[0])
    port = int(httpd.server_address[1])
    console.print(f"Console on [bold]http://{host}:{port}[/]")
    if args.host not in {"127.0.0.1", "localhost"}:
        console.print(
            "[yellow]Listening beyond loopback.[/] Put TLS in front of it and keep "
            "the port firewalled except for your proxy."
        )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        console.print("\n[dim]Console stopped.[/]")
    finally:
        httpd.runs.shutdown()
        httpd.server_close()
    return 0


__all__ = ["DEFAULT_PORT", "run_web"]
