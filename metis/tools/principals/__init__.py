"""Principal registry, origin-scoped sessions, TOTP generation, and BOLA/IDOR evaluation tools."""

from metis.tools.principals.tools import (
    analyze_differential_responses,
    clear_principals,
    compute_totp,
    evaluate_differential_access,
    generate_totp_code,
    get_principal_record,
    get_principals_snapshot,
    hydrate_principals_from_disk,
    list_principals,
    normalize_origin_host,
    register_principal,
    replay_across_principals,
    resolve_session_for_origin,
    restore_principals_snapshot,
)


__all__ = [
    "analyze_differential_responses",
    "clear_principals",
    "compute_totp",
    "evaluate_differential_access",
    "generate_totp_code",
    "get_principal_record",
    "get_principals_snapshot",
    "hydrate_principals_from_disk",
    "list_principals",
    "normalize_origin_host",
    "register_principal",
    "replay_across_principals",
    "resolve_session_for_origin",
    "restore_principals_snapshot",
]
