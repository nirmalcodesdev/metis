"""What this process is actually running.

A gateway holds old Python in memory, so the console can be serving yesterday's
routes while the working tree says otherwise. That is invisible in the browser
and looks exactly like a missing feature, so the health endpoint reports the
build it loaded rather than leaving operators to infer it from a 404.
"""

from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path


_STARTED = time.time()


def _git_commit(root: Path) -> str | None:
    try:
        result = subprocess.run(  # noqa: S603 - fixed argv, no shell
            ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    commit = result.stdout.strip()
    return commit or None


def _source_mtime(package_root: Path) -> float | None:
    """Newest mtime among this package's own modules."""
    newest: float | None = None
    for path in package_root.glob("*.py"):
        try:
            stamp = path.stat().st_mtime
        except OSError:
            continue
        newest = stamp if newest is None else max(newest, stamp)
    return newest


@dataclass(frozen=True, slots=True)
class Build:
    version: str
    commit: str | None
    code_mtime: float | None
    started_at: float

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "commit": self.commit,
            "code_mtime": self.code_mtime,
            "started_at": self.started_at,
            "uptime_seconds": round(time.time() - self.started_at, 1),
        }

    def stale_by(self, root: Path) -> float:
        """Seconds by which the loaded code is older than the working tree."""
        newest = _source_mtime(root)
        if newest is None or self.code_mtime is None:
            return 0.0
        return max(0.0, newest - self.code_mtime)


def describe(package_root: Path) -> Build:
    version = os.environ.get("METIS_BUILD_ID", "").strip() or "dev"
    return Build(
        version=version,
        commit=_git_commit(package_root.parents[2]),
        code_mtime=_source_mtime(package_root),
        started_at=_STARTED,
    )


__all__ = ["Build", "describe"]
