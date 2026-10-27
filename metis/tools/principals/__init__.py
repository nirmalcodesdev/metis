"""Principal registry, origin-scoped sessions, TOTP generation, and BOLA/IDOR evaluation tools."""

from metis.tools.principals.erg import (
    add_entity,
    clear_erg,
    hydrate_erg_from_disk,
    list_principal_entities,
    map_entity_relationship,
    record_principal_entity,
    substitute_omni_zone_ids,
)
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
    "add_entity",
    "analyze_differential_responses",
    "clear_erg",
    "clear_principals",
    "compute_totp",
    "evaluate_differential_access",
    "generate_totp_code",
    "get_principal_record",
    "get_principals_snapshot",
    "hydrate_erg_from_disk",
    "hydrate_principals_from_disk",
    "list_principal_entities",
    "list_principals",
    "map_entity_relationship",
    "normalize_origin_host",
    "record_principal_entity",
    "register_principal",
    "replay_across_principals",
    "resolve_session_for_origin",
    "restore_principals_snapshot",
    "substitute_omni_zone_ids",
]
