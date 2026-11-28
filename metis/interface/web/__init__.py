"""Self-hosted Metis console.

The gateway owns accounts, the SQLite index, and one worker process per scan.
This package starts with the account gate and storage layer; the scan surfaces
are built on top of the same control plane the Go TUI already speaks.
"""

from __future__ import annotations

from metis.interface.web.server import serve


__all__ = ["serve"]
