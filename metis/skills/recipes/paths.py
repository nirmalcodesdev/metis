"""Where the shared data tables live.

Kept apart from :mod:`metis.skills.recipes.tables` so the table loader can be
imported (and its root redirected in tests) without pulling in the recipe
corpus, which imports ``agents``.
"""

from __future__ import annotations

from pathlib import Path


_override: Path | None = None


def tables_dir() -> Path:
    """Directory holding the shared decision tables (``skills/data``)."""
    if _override is not None:
        return _override
    # Kept local: resource_paths pulls in packaging probes that are not worth
    # paying for at import time in a library module.
    from metis.utils.resource_paths import get_metis_resource_path  # noqa: PLC0415

    return get_metis_resource_path("skills") / "data"


def set_tables_dir(path: str | Path | None) -> None:
    """Point the loader at another tree (tests, packaged runs)."""
    global _override  # noqa: PLW0603
    _override = Path(path) if path is not None else None
