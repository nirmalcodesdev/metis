"""Durable record of every run, so history survives a gateway restart.

The supervisor keeps live runs in memory; this module is the write-behind copy
that lets a fresh gateway say what happened before it started. It never raises
into a scan - a bookkeeping hiccup logs and carries on, because losing a run is
worse than losing its row.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from typing import TYPE_CHECKING, Any

from metis.interface.web.db import open_database, utc_now


if TYPE_CHECKING:
    from pathlib import Path

    from metis.interface.web.runs import Run


LOGGER = logging.getLogger(__name__)

_COLUMNS = (
    "id",
    "target",
    "instruction",
    "mode",
    "budget",
    "status",
    "error",
    "scan_state",
    "usage",
    "created_at",
    "updated_at",
    "created_by",
)


class RunStore:
    """One row per run in the console database; last known state wins."""

    def __init__(self, data_dir: Path) -> None:
        self._path = data_dir / "console.db"

    def _write(self, sql: str, params: tuple[Any, ...]) -> None:
        connection = self._connection()
        if connection is None:
            return
        try:
            with connection:
                connection.execute(sql, params)
        except sqlite3.Error as exc:
            LOGGER.warning("run store write failed: %s", exc)
        finally:
            connection.close()

    def _connection(self) -> sqlite3.Connection | None:
        try:
            return open_database(self._path)
        except (OSError, sqlite3.Error) as exc:
            LOGGER.warning("run store unavailable at %s: %s", self._path, exc)
            return None

    @staticmethod
    def _values(run: Run) -> tuple[Any, ...]:
        return (
            run.id,
            run.target,
            run.instruction,
            run.mode,
            run.budget,
            run.status,
            run.error,
            run.scan_state,
            json.dumps(run.usage or {}, separators=(",", ":"), default=str),
            run.created_at,
            utc_now(),
            run.created_by,
        )

    def insert(self, run: Run) -> None:
        placeholders = ", ".join("?" for _ in _COLUMNS)
        self._write(
            # The column names are a module constant, never input.
            f"INSERT OR REPLACE INTO runs ({', '.join(_COLUMNS)}) VALUES ({placeholders})",  # noqa: S608
            self._values(run),
        )

    def update(self, run: Run) -> None:
        self._write(
            "UPDATE runs SET target = ?, instruction = ?, mode = ?, budget = ?, status = ?,"
            " error = ?, scan_state = ?, usage = ?, created_at = ?, updated_at = ?,"
            " created_by = ? WHERE id = ?",
            (
                run.target,
                run.instruction,
                run.mode,
                run.budget,
                run.status,
                run.error,
                run.scan_state,
                json.dumps(run.usage or {}, separators=(",", ":"), default=str),
                run.created_at,
                utc_now(),
                run.created_by,
                run.id,
            ),
        )

    def delete(self, run_id: str) -> None:
        self._write("DELETE FROM runs WHERE id = ?", (run_id,))

    def load(self) -> list[dict[str, Any]]:
        connection = self._connection()
        if connection is None:
            return []
        try:
            rows = connection.execute(
                # The column names are a module constant, never input.
                f"SELECT {', '.join(_COLUMNS)} FROM runs ORDER BY created_at"  # noqa: S608
            ).fetchall()
        except sqlite3.Error as exc:
            LOGGER.warning("run store read failed: %s", exc)
            return []
        finally:
            connection.close()
        return [dict(row) for row in rows]


__all__ = ["RunStore"]
