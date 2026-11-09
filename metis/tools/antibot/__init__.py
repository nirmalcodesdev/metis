"""Anti-bot resilience subsystem providing detection, token harvesting, and clearance caching."""

from __future__ import annotations

from metis.tools.antibot.detection import AntibotDetectionResult, detect_antibot_barrier
from metis.tools.antibot.storage import (
    clear_clearance,
    get_clearance,
    get_cli_flags,
    get_cookie_header,
    list_clearances,
    save_clearance,
)
from metis.tools.antibot.tools import (
    get_antibot_clearance_status,
    harvest_antibot_clearance,
)


__all__ = [
    "AntibotDetectionResult",
    "clear_clearance",
    "detect_antibot_barrier",
    "get_antibot_clearance_status",
    "get_clearance",
    "get_cli_flags",
    "get_cookie_header",
    "harvest_antibot_clearance",
    "list_clearances",
    "save_clearance",
]
